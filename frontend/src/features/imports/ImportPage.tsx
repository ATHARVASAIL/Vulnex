import { Download, FileUp, ShieldCheck } from "lucide-react";
import { useRef, useState, type FormEvent } from "react";
import { Link, useLocation, useNavigate, useSearchParams } from "react-router";

import { imports as api } from "../../api/endpoints";
import type { ImporterKind, UndoResult } from "../../api/types";
import { useWorkspace } from "../../app/WorkspaceContext";
import { Button, Card, EmptyState, ErrorState, Select, Skeleton } from "../../components/ui";
import { Field } from "../../components/ui/form";
import { useAction } from "../../hooks/useAction";
import { useApi } from "../../hooks/useApi";
import { useAssessmentChoices } from "../../hooks/useAssessmentChoices";
import { formatBytes, guessImporter, readHead } from "./guess";
import { ImportsTable } from "./ImportsTable";

export function ImportPage() {
  const navigate = useNavigate();
  const [sp] = useSearchParams();
  const undone = (useLocation().state as { undone?: UndoResult & { file: string } } | null)?.undone;
  const { current } = useWorkspace();
  const choices = useAssessmentChoices(current?.id);
  const importers = useApi("importers", (s) => api.importers(s));
  const allowed = choices.items.filter((a) => a.permissions.write_findings && a.permissions.manage_assets);
  const [picked, setPicked] = useState(sp.get("assessment") ?? "");
  // A preselected assessment the user can't import into is ignored.
  const assessmentId = allowed.some((a) => a.id === picked) ? picked : "";
  const [kind, setKind] = useState<ImporterKind | "">((sp.get("importer") as ImporterKind | null) ?? "");
  const [file, setFile] = useState<File>();
  const [errors, setErrors] = useState<Record<string, string>>({});
  const upload = useAction();
  const spec = importers.data?.find((i) => i.kind === kind);
  // null: the server sets no size limit (files are streamed from disk).
  const maxBytes = importers.data?.[0]?.max_bytes ?? null;

  const latest = useRef<File>(undefined);
  const onFile = async (f: File | undefined) => {
    latest.current = f;
    setFile(f);
    setErrors((e) => ({ ...e, file: "" }));
    upload.clearError();
    if (!f) return;
    let head = "";
    try {
      head = await readHead(f);
    } catch {
      /* unreadable here; the user picks the format and the server validates */
    }
    const guess = guessImporter(f.name, head);
    // Ignore a slow read of a file that has since been replaced.
    if (guess && latest.current === f) setKind(guess);
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const local: Record<string, string> = {};
    if (!assessmentId) local.assessment = "Choose an assessment.";
    if (!kind) local.kind = "Choose the file format.";
    else if (spec?.enabled === false) local.kind = `${spec.label} imports are turned off for this workspace.`;
    if (!file) local.file = "Choose a file.";
    else if (file.size === 0) local.file = "The file is empty.";
    else if (maxBytes !== null && file.size > maxBytes) local.file = `The file is larger than ${formatBytes(maxBytes)}.`;
    else if (spec && !spec.extensions.some((x) => file.name.toLowerCase().endsWith(x)))
      local.file = `${spec.label} files end in ${spec.extensions.join(", ")}.`;
    setErrors(local);
    if (Object.values(local).some(Boolean)) return;
    const result = await upload.run(() => api.upload(assessmentId, kind as ImporterKind, file!));
    if (result) navigate(`/imports/${result.id}${result.already_imported ? "?duplicate=1" : ""}`);
  };

  const failedImportId =
    upload.error?.status === 422 && upload.error.details && !Array.isArray(upload.error.details)
      ? (upload.error.details as { import_id?: string }).import_id
      : undefined;
  const serverFieldError = upload.error?.fieldErrors ?? {};

  // The list may show an assessment the user can read but not import into.
  const listed = choices.items.find((a) => a.id === picked);
  const importsCard = (
    <Card title={listed ? `Imports — ${listed.name}` : "Imports in this workspace"} bodyClassName="p-0">
      <ImportsTable assessmentId={listed?.id} compact={!!listed} paginate />
    </Card>
  );

  if (choices.error) return <ErrorState message={choices.error.message} requestId={choices.error.requestId} onRetry={choices.reload} />;
  if (choices.data && allowed.length === 0) {
    return (
      <div className="space-y-5">
        <EmptyState icon={<FileUp size={22} />} title="You can't import into any assessment">
          Testers, leads and managers of an active assessment can import scan results.
        </EmptyState>
        {importsCard}
      </div>
    );
  }
  return (
    <div className="space-y-5">
      <div>
        <Link to="/vulnerabilities" className="text-xs text-ink-muted hover:text-ink">
          ← Vulnerability Management
        </Link>
        <h1 className="mt-2 text-xl font-semibold text-ink">Import scan results</h1>
        <p className="mt-1 flex items-start gap-1.5 text-sm text-ink-muted">
          <ShieldCheck size={15} className="mt-0.5 shrink-0 text-accent" />
          File import only — VULNEX never connects to scanners or targets. Import results only from systems you are authorized to test.
        </p>
      </div>
      {undone && (
        <p className="rounded-lg border border-accent/30 bg-accent/10 px-3 py-2 text-sm text-ink" role="status">
          Import of {undone.file} undone: {undone.findings_removed} finding(s), {undone.assets_removed} asset(s) and{" "}
          {undone.evidence_removed} evidence item(s) removed.
        </p>
      )}
      <div className="grid items-start gap-5 xl:grid-cols-5">
        <Card title="Upload" className="xl:col-span-3">
          <form onSubmit={submit} noValidate className="space-y-4">
            {upload.error && (
              <ErrorState
                message={
                  upload.error.status === 413
                    ? maxBytes !== null
                      ? `The file is larger than ${formatBytes(maxBytes)}.`
                      : upload.error.message
                    : (Object.values(serverFieldError)[0] ?? upload.error.message)
                }
                requestId={upload.error.requestId}
              />
            )}
            {failedImportId && (
              <p className="text-sm">
                <Link className="text-accent hover:underline" to={`/imports/${failedImportId}`}>
                  View the failed import record
                </Link>
              </p>
            )}
            <Field label="Assessment" htmlFor="imp-assessment" required error={errors.assessment}>
              <Select id="imp-assessment" className="w-full" value={assessmentId} onChange={(e) => setPicked(e.target.value)}>
                <option value="">Choose…</option>
                {allowed.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name}
                  </option>
                ))}
              </Select>
            </Field>
            <Field
              label="File"
              htmlFor="imp-file"
              required
              error={errors.file}
              hint={`${maxBytes !== null ? `Up to ${formatBytes(maxBytes)}.` : "Any size."} The format is detected from the file when possible.`}
            >
              <input
                id="imp-file"
                type="file"
                accept={spec ? spec.extensions.join(",") : ".xml,.json,.jsonl,.yaml,.yml,.csv,.txt"}
                onChange={(e) => onFile(e.target.files?.[0])}
                className="block w-full text-sm text-ink-muted file:mr-3 file:rounded-md file:border-0 file:bg-navy-800 file:px-3 file:py-1.5 file:text-sm file:text-ink hover:file:bg-navy-700"
              />
              {file && (
                <p className="mt-1 text-xs text-ink-faint">
                  {file.name} · {formatBytes(file.size)}
                </p>
              )}
            </Field>
            <Field label="Format" htmlFor="imp-kind" required error={errors.kind}>
              <Select id="imp-kind" className="w-full" value={kind} onChange={(e) => setKind(e.target.value as ImporterKind | "")}>
                <option value="">Choose…</option>
                {(importers.data ?? []).map((i) => (
                  <option key={i.kind} value={i.kind} disabled={i.enabled === false}>
                    {i.label}
                    {i.enabled === false ? " (turned off)" : ""}
                  </option>
                ))}
              </Select>
            </Field>
            <div className="flex justify-end">
              {/* Until the assessment list arrives, a preselected ?assessment= can't be
                  checked yet; submitting then would wrongly say none is chosen. */}
              <Button type="submit" variant="primary" disabled={upload.pending || !choices.data}>
                <FileUp size={15} /> {upload.pending ? "Importing…" : "Import"}
              </Button>
            </div>
            {upload.pending && file && file.size > 20_000_000 && (
              <p className="text-sm text-ink-muted" role="status">
                Importing a {formatBytes(file.size)} file. Large exports take a minute or more (about 1 minute per
                150 MB); keep this page open.
              </p>
            )}
          </form>
        </Card>
        <Card title={spec ? `${spec.label}` : "Supported formats"} className="xl:col-span-2">
          {importers.error ? (
            <ErrorState message={importers.error.message} requestId={importers.error.requestId} onRetry={importers.reload} />
          ) : !importers.data ? (
            <Skeleton className="h-40" />
          ) : spec ? (
            <div className="space-y-3 text-sm">
              <p className="text-ink-muted">Creates: {spec.creates}.</p>
              <ol className="list-decimal space-y-1.5 pl-5 text-ink">
                {spec.instructions.map((step) => (
                  <li key={step}>{step}</li>
                ))}
              </ol>
              {spec.kind === "csv" && (
                <a href={api.templateUrl} className="inline-flex items-center gap-1.5 text-accent hover:underline" download>
                  <Download size={14} /> Download the CSV template
                </a>
              )}
              <p className="text-xs text-ink-faint">Accepted: {spec.extensions.join(", ")} · file import, no live connection.</p>
              {spec.enabled === false && (
                <p role="alert" className="text-xs text-sev-high">
                  An administrator turned these imports off for this workspace (Integrations).
                </p>
              )}
            </div>
          ) : (
            <ul className="space-y-2 text-sm">
              {importers.data.map((i) => (
                <li key={i.kind}>
                  <button type="button" className="text-left font-medium text-ink hover:text-accent" onClick={() => setKind(i.kind)}>
                    {i.label}
                  </button>
                  <div className="text-xs text-ink-muted">{i.creates}</div>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>
      {importsCard}
    </div>
  );
}
