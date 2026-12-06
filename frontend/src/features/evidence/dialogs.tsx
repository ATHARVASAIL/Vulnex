import { AlertTriangle, Upload } from "lucide-react";
import { useId, useState, type FormEvent } from "react";

import { evidence } from "../../api/endpoints";
import type { EvidenceDetail, EvidenceKind, EvidenceLimits, EvidencePatch, EvidenceType } from "../../api/types";
import { Button, Select } from "../../components/ui";
import { Dialog, Field, TextArea, TextInput } from "../../components/ui/form";
import { useAction } from "../../hooks/useAction";
import { EVIDENCE_TYPE_LABEL } from "../../lib/labels";
import { formatBytes } from "../imports/guess";
import {
  checkFile,
  EVIDENCE_TYPES,
  extensionsFor,
  formatLimit,
  isoToLocal,
  kindsFor,
  localToIso,
  nowLocal,
} from "./evidenceMeta";
import { FindingSelect } from "./shared";
import { useEvidenceLimits } from "./useEvidenceLimits";

const TITLE_MAX = 300;
const DESCRIPTION_MAX = 5000;
const NOTE_MAX = 500;

export function ErrorBanner({ message }: { message?: string }) {
  if (!message) return null;
  return (
    <p role="alert" className="flex items-start gap-2 rounded-lg border border-sev-critical/30 bg-sev-critical/10 px-3 py-2 text-sm text-ink">
      <AlertTriangle size={15} className="mt-0.5 shrink-0 text-sev-critical" /> {message}
    </p>
  );
}

function Check({ label, checked, onChange, hint }: { label: string; checked: boolean; onChange: (v: boolean) => void; hint?: string }) {
  return (
    <label className="flex items-start gap-2 text-sm text-ink">
      <input type="checkbox" className="mt-0.5 accent-[rgb(var(--accent))]" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span>
        {label}
        {hint && <span className="block text-xs text-ink-faint">{hint}</span>}
      </span>
    </label>
  );
}

/** File or pasted text, constrained to what the evidence type may hold. */
function ContentInput({
  idPrefix,
  type,
  limits,
  mode,
  setMode,
  file,
  setFile,
  text,
  setText,
  errors,
}: {
  idPrefix: string;
  type: EvidenceType;
  limits?: EvidenceLimits;
  mode: "file" | "text";
  setMode: (m: "file" | "text") => void;
  file: File | null;
  setFile: (f: File | null) => void;
  text: string;
  setText: (t: string) => void;
  errors: Record<string, string>;
}) {
  const kinds = kindsFor(type, limits);
  const canPaste = kinds.includes("text");
  const effective = canPaste ? mode : "file";
  const accept = extensionsFor(type, limits).join(",");
  return (
    <div className="space-y-2">
      {canPaste && (
        <div role="radiogroup" aria-label="Content" className="flex gap-4 text-sm text-ink">
          {(["file", "text"] as const).map((m) => (
            <label key={m} className="flex items-center gap-1.5">
              <input type="radio" name={`${idPrefix}-mode`} checked={effective === m} onChange={() => setMode(m)} />
              {m === "file" ? "Upload a file" : "Paste text"}
            </label>
          ))}
        </div>
      )}
      {effective === "file" ? (
        <Field
          label="File"
          htmlFor={`${idPrefix}-file`}
          required
          error={errors.file}
          hint={
            limits
              ? `${extensionsFor(type, limits).join(", ")} · up to ${formatLimit(limits.max_bytes)}. Checked by content, not just the name.`
              : undefined
          }
        >
          <input
            id={`${idPrefix}-file`}
            type="file"
            accept={accept || undefined}
            onChange={(e) => setFile(e.target.files?.[0] ?? null)}
            className="block w-full text-sm text-ink-muted file:mr-3 file:rounded-md file:border file:border-line file:bg-navy-850 file:px-3 file:py-1.5 file:text-ink"
          />
          {file && (
            <p className="mt-1 text-xs text-ink-faint">
              {file.name} · {formatBytes(file.size)}
            </p>
          )}
        </Field>
      ) : (
        <Field
          label="Text"
          htmlFor={`${idPrefix}-text`}
          required
          error={errors.text}
          hint="Paste the request, response, log or note exactly as observed. Credentials are masked when shown."
        >
          <TextArea
            id={`${idPrefix}-text`}
            rows={8}
            className="font-mono text-xs"
            value={text}
            invalid={!!errors.text}
            onChange={(e) => setText(e.target.value)}
          />
        </Field>
      )}
    </div>
  );
}

function contentProblem(
  mode: "file" | "text",
  type: EvidenceType,
  file: File | null,
  text: string,
  limits?: EvidenceLimits,
): Record<string, string> {
  const canPaste = kindsFor(type, limits).includes("text");
  if (mode === "text" && canPaste) {
    if (!text.trim()) return { text: "Paste the text, or switch to uploading a file." };
    if (limits && text.length > limits.max_text_chars) return { text: `Text is limited to ${limits.max_text_chars.toLocaleString()} characters.` };
    if (limits && new Blob([text]).size > limits.max_bytes) return { text: `Text is larger than ${formatLimit(limits.max_bytes)}.` };
    return {};
  }
  if (!file) return { file: "Choose a file." };
  const problem = checkFile(file, type, limits);
  return problem ? { file: problem } : {};
}

// ---------------------------------------------------------------- upload
export function UploadDialog({
  open,
  onClose,
  assessmentId,
  finding,
  onSaved,
}: {
  open: boolean;
  onClose: () => void;
  assessmentId: string;
  /** Attach to this finding (the finding page's "Add evidence"). */
  finding?: { id: string; label: string };
  onSaved: (d: EvidenceDetail) => void;
}) {
  const id = useId();
  const limits = useEvidenceLimits(assessmentId, open);
  const [type, setType] = useState<EvidenceType>("http_request");
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [findingId, setFindingId] = useState(finding?.id ?? "");
  const [capturedAt, setCapturedAt] = useState("");
  const [restricted, setRestricted] = useState(false);
  const [mode, setMode] = useState<"file" | "text">("file");
  const [file, setFile] = useState<File | null>(null);
  const [text, setText] = useState("");
  const [clientErrors, setClientErrors] = useState<Record<string, string>>({});
  const action = useAction();
  const fe = { ...(action.error?.fieldErrors ?? {}), ...clientErrors };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const errs: Record<string, string> = {};
    if (!title.trim()) errs.title = "Give the evidence a title.";
    Object.assign(errs, contentProblem(mode, type, file, text, limits.data));
    if (capturedAt && new Date(capturedAt) > new Date()) errs.captured_at = "That time is in the future.";
    setClientErrors(errs);
    if (Object.keys(errs).length) return;
    const form = new FormData();
    form.set("assessment_id", assessmentId);
    form.set("evidence_type", type);
    form.set("title", title.trim());
    if (description.trim()) form.set("description", description.trim());
    if (findingId) form.set("vulnerability_id", findingId);
    const iso = localToIso(capturedAt);
    if (iso) form.set("captured_at", iso);
    form.set("restricted", String(restricted));
    const pasting = mode === "text" && kindsFor(type, limits.data).includes("text");
    if (pasting) form.set("text", text);
    else if (file) form.set("file", file, file.name);
    const out = await action.run(() => evidence.create(form));
    if (out) onSaved(out);
  };

  const lim = limits.data;
  const nearlyFull = lim && lim.quota_bytes > 0 && lim.used_bytes / lim.quota_bytes > 0.9;
  return (
    <Dialog open={open} title="Add evidence" onClose={onClose}>
      <form onSubmit={submit} className="max-h-[75vh] space-y-3 overflow-y-auto pr-1" noValidate>
        <ErrorBanner message={action.error && !Object.keys(action.error.fieldErrors).length ? action.error.message : undefined} />
        {limits.error && <ErrorBanner message={limits.error.message} />}
        <Field label="Type" htmlFor={`${id}-type`} required error={fe.evidence_type}>
          <Select
            id={`${id}-type`}
            className="w-full"
            value={type}
            onChange={(e) => {
              setType(e.target.value as EvidenceType);
              setClientErrors({});
            }}
          >
            {EVIDENCE_TYPES.map((t) => (
              <option key={t} value={t}>
                {EVIDENCE_TYPE_LABEL[t]}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Title" htmlFor={`${id}-title`} required error={fe.title}>
          <TextInput id={`${id}-title`} value={title} maxLength={TITLE_MAX} invalid={!!fe.title} onChange={(e) => setTitle(e.target.value)} />
        </Field>
        <ContentInput
          idPrefix={id}
          type={type}
          limits={lim}
          mode={mode}
          setMode={setMode}
          file={file}
          setFile={setFile}
          text={text}
          setText={setText}
          errors={fe}
        />
        <Field label="Finding" htmlFor={`${id}-finding`} error={fe.vulnerability_id}>
          <FindingSelect id={`${id}-finding`} assessmentId={assessmentId} value={findingId} onChange={setFindingId} current={finding ?? null} />
        </Field>
        <Field label="Captured at (optional)" htmlFor={`${id}-captured`} error={fe.captured_at} hint="When you observed it, if not now.">
          <TextInput
            id={`${id}-captured`}
            type="datetime-local"
            max={nowLocal()}
            value={capturedAt}
            onChange={(e) => setCapturedAt(e.target.value)}
          />
        </Field>
        <Field label="Description (optional)" htmlFor={`${id}-desc`} error={fe.description}>
          <TextArea id={`${id}-desc`} rows={3} maxLength={DESCRIPTION_MAX} value={description} onChange={(e) => setDescription(e.target.value)} />
        </Field>
        <Check
          label="Restricted"
          checked={restricted}
          onChange={setRestricted}
          hint="Observers see only the title. The content is never sent to the AI analyst; every opening is audited."
        />
        {lim && lim.quota_bytes > 0 && (
          <p className={nearlyFull ? "text-xs text-sev-high" : "text-xs text-ink-faint"}>
            Storage used by this assessment: {formatBytes(lim.used_bytes)} of {formatLimit(lim.quota_bytes)}.
          </p>
        )}
        <div className="flex justify-end gap-2 pt-1">
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" variant="primary" disabled={action.pending}>
            <Upload size={14} /> {action.pending ? "Uploading…" : "Add evidence"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

// ------------------------------------------------------- new content version
export function ContentDialog({
  open,
  onClose,
  item,
  onSaved,
}: {
  open: boolean;
  onClose: () => void;
  item: EvidenceDetail;
  onSaved: (d: EvidenceDetail) => void;
}) {
  const id = useId();
  const limits = useEvidenceLimits(item.assessment_id, open);
  const [mode, setMode] = useState<"file" | "text">(item.has_file ? "file" : "text");
  const [file, setFile] = useState<File | null>(null);
  const [text, setText] = useState("");
  const [note, setNote] = useState("");
  const [clientErrors, setClientErrors] = useState<Record<string, string>>({});
  const action = useAction();
  const fe = { ...(action.error?.fieldErrors ?? {}), ...clientErrors };
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const errs = contentProblem(mode, item.evidence_type, file, text, limits.data);
    setClientErrors(errs);
    if (Object.keys(errs).length) return;
    const form = new FormData();
    const pasting = mode === "text" && kindsFor(item.evidence_type, limits.data).includes("text");
    if (pasting) form.set("text", text);
    else if (file) form.set("file", file, file.name);
    if (note.trim()) form.set("change_note", note.trim());
    const out = await action.run(() => evidence.replaceContent(item.id, form));
    if (out) onSaved(out);
  };
  return (
    <Dialog open={open} title="Upload a new version" onClose={onClose}>
      <form onSubmit={submit} className="space-y-3" noValidate>
        <p className="text-sm text-ink-muted">
          Version {item.version} is kept in the history and stays available. The new content becomes version {item.version + 1}.
        </p>
        <ErrorBanner message={action.error && !Object.keys(action.error.fieldErrors).length ? action.error.message : undefined} />
        <ContentInput
          idPrefix={id}
          type={item.evidence_type}
          limits={limits.data}
          mode={mode}
          setMode={setMode}
          file={file}
          setFile={setFile}
          text={text}
          setText={setText}
          errors={fe}
        />
        <Field label="What changed (optional)" htmlFor={`${id}-note`} error={fe.change_note}>
          <TextInput id={`${id}-note`} value={note} maxLength={NOTE_MAX} onChange={(e) => setNote(e.target.value)} />
        </Field>
        <div className="flex justify-end gap-2">
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" variant="primary" disabled={action.pending}>
            {action.pending ? "Uploading…" : "Save new version"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

// ------------------------------------------------------------------- edit
export function EditDialog({
  open,
  onClose,
  item,
  onSaved,
}: {
  open: boolean;
  onClose: () => void;
  item: EvidenceDetail;
  onSaved: (d: EvidenceDetail) => void;
}) {
  const id = useId();
  const imported = item.source === "import";
  const [type, setType] = useState<EvidenceType>(item.evidence_type);
  const [title, setTitle] = useState(item.title);
  const [description, setDescription] = useState(item.description ?? "");
  const [findingId, setFindingId] = useState(item.finding?.id ?? "");
  const [capturedAt, setCapturedAt] = useState(isoToLocal(item.captured_at));
  const [restricted, setRestricted] = useState(item.restricted);
  const [note, setNote] = useState("");
  const [clientError, setClientError] = useState<string>();
  const action = useAction();
  const fe = action.error?.fieldErrors ?? {};
  // Types that can hold this item's current content.
  const types = EVIDENCE_TYPES.filter((t) => kindsFor(t).includes(item.kind as EvidenceKind));

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!title.trim()) return setClientError("Give the evidence a title.");
    if (capturedAt && new Date(capturedAt) > new Date()) return setClientError("The capture time is in the future.");
    setClientError(undefined);
    const patch: EvidencePatch = {};
    if (title.trim() !== item.title) patch.title = title.trim();
    if ((description.trim() || null) !== (item.description ?? null)) patch.description = description.trim() || null;
    if (type !== item.evidence_type) patch.evidence_type = type;
    if (!imported && (findingId || null) !== (item.finding?.id ?? null)) patch.vulnerability_id = findingId || null;
    if (restricted !== item.restricted) patch.restricted = restricted;
    const iso = localToIso(capturedAt);
    if (isoToLocal(iso) !== isoToLocal(item.captured_at)) patch.captured_at = iso;
    if (!Object.keys(patch).length) return onClose();
    if (note.trim()) patch.change_note = note.trim();
    const out = await action.run(() => evidence.update(item.id, patch));
    if (out) onSaved(out);
  };

  return (
    <Dialog open={open} title="Edit evidence" onClose={onClose}>
      <form onSubmit={submit} className="max-h-[75vh] space-y-3 overflow-y-auto pr-1" noValidate>
        <ErrorBanner message={clientError ?? (action.error && !Object.keys(fe).length ? action.error.message : undefined)} />
        <Field label="Title" htmlFor={`${id}-title`} required error={fe.title}>
          <TextInput id={`${id}-title`} value={title} maxLength={TITLE_MAX} onChange={(e) => setTitle(e.target.value)} />
        </Field>
        <Field label="Type" htmlFor={`${id}-type`} error={fe.evidence_type} hint={imported ? "Imported evidence keeps its type." : undefined}>
          <Select id={`${id}-type`} className="w-full" value={type} disabled={imported} onChange={(e) => setType(e.target.value as EvidenceType)}>
            {types.map((t) => (
              <option key={t} value={t}>
                {EVIDENCE_TYPE_LABEL[t]}
              </option>
            ))}
          </Select>
        </Field>
        <Field
          label="Finding"
          htmlFor={`${id}-finding`}
          error={fe.vulnerability_id}
          hint={imported ? "Imported evidence stays with the finding the scanner reported." : undefined}
        >
          <FindingSelect
            id={`${id}-finding`}
            assessmentId={item.assessment_id}
            value={findingId}
            onChange={setFindingId}
            disabled={imported}
            current={item.finding ? { id: item.finding.id, label: `${item.finding.finding_ref} · ${item.finding.title}` } : null}
          />
        </Field>
        <Field label="Captured at" htmlFor={`${id}-captured`} error={fe.captured_at}>
          <TextInput id={`${id}-captured`} type="datetime-local" max={nowLocal()} value={capturedAt} onChange={(e) => setCapturedAt(e.target.value)} />
        </Field>
        <Field label="Description" htmlFor={`${id}-desc`} error={fe.description}>
          <TextArea id={`${id}-desc`} rows={3} maxLength={DESCRIPTION_MAX} value={description} onChange={(e) => setDescription(e.target.value)} />
        </Field>
        <Check
          label="Restricted"
          checked={restricted}
          onChange={setRestricted}
          hint="Observers see only the title. Never sent to the AI analyst; every opening is audited."
        />
        <Field label="What changed (optional)" htmlFor={`${id}-note`} error={fe.change_note}>
          <TextInput id={`${id}-note`} value={note} maxLength={NOTE_MAX} onChange={(e) => setNote(e.target.value)} />
        </Field>
        <p className="text-xs text-ink-faint">The current state is kept in the history before your change is saved.</p>
        <div className="flex justify-end gap-2">
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" variant="primary" disabled={action.pending}>
            {action.pending ? "Saving…" : "Save"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
