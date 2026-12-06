import { Download, FileCheck2, Lock, Trash2 } from "lucide-react";
import { useState } from "react";

import { ApiError, saveBlob } from "../../api/client";
import { reports } from "../../api/endpoints";
import type { ReportArtifact, ReportDetail, ReportFormat } from "../../api/types";
import { Button, Card, EmptyState, ErrorState, Skeleton } from "../../components/ui";
import { Dialog } from "../../components/ui/form";
import { useApi } from "../../hooks/useApi";
import { fmtRelative } from "../../lib/format";
import { formatBytes } from "../imports/guess";
import { UnsavedNote } from "./PreviewTab";
import { FORMATS, REPORT_STATUS_LABEL } from "./reportMeta";

/** Download the report now, or issue a kept, checksummed file. */
export function FilesTab({ report, unsaved = false }: { report: ReportDetail; unsaved?: boolean }) {
  const files = useApi(report.permissions.issue ? `report-files:${report.id}` : null, (s) => reports.artifacts(report.id, s));
  const [busy, setBusy] = useState<string>();
  const [error, setError] = useState<ApiError>();
  const [flash, setFlash] = useState<string>();
  const [removing, setRemoving] = useState<ReportArtifact>();
  const can = report.permissions.export && (report.permissions.restricted || !report.contains_restricted);

  async function run(label: string, fn: () => Promise<void>) {
    setBusy(label);
    setError(undefined);
    setFlash(undefined);
    try {
      await fn();
    } catch (e) {
      setError(e instanceof ApiError ? e : new ApiError(0, "unknown", "Something went wrong."));
    } finally {
      setBusy(undefined);
    }
  }

  const downloadNow = (fmt: ReportFormat) =>
    run(`now:${fmt}`, async () => {
      const { blob, filename } = await reports.render(report.id, fmt);
      saveBlob(blob, filename);
    });
  const issue = (fmt: ReportFormat) =>
    run(`issue:${fmt}`, async () => {
      const a = await reports.issue(report.id, fmt);
      setFlash(`Issued ${a.filename}.`);
      files.reload();
    });

  return (
    <div className="space-y-4">
      {unsaved && <UnsavedNote />}
      {!can && (
        <EmptyState icon={<Lock size={20} />} title="Export not available">
          {!report.permissions.export
            ? "Testers, reviewers, leads and managers of this assessment can export reports."
            : "This report holds restricted evidence; only people who may reveal evidence can export it."}
        </EmptyState>
      )}
      {error && (
        <p role="alert" className="rounded-lg border border-sev-critical/40 bg-sev-critical/10 px-3 py-2 text-sm text-ink">
          {error.message}
        </p>
      )}
      {flash && (
        <p role="status" className="rounded-lg border border-accent/30 bg-accent/10 px-3 py-2 text-sm text-ink">
          {flash}
        </p>
      )}
      {can && (
        <div className="grid gap-4 md:grid-cols-2">
          <Card title="Download now" subtitle="The report as it is now. Not kept; the download is recorded in the audit log.">
            <div className="flex flex-wrap gap-2">
              {FORMATS.map((f) => (
                <Button key={f.key} onClick={() => downloadNow(f.key)} disabled={!!busy} title={f.hint}>
                  <f.icon size={14} /> {busy === `now:${f.key}` ? "Preparing…" : f.label}
                </Button>
              ))}
            </div>
          </Card>
          {report.permissions.issue ? (
            <Card
              title="Issue a file"
              subtitle={`Kept with its checksum as the record of version ${report.version} (${REPORT_STATUS_LABEL[report.status].toLowerCase()}).`}
            >
              <div className="flex flex-wrap gap-2">
                {FORMATS.map((f) => (
                  <Button key={f.key} variant="primary" onClick={() => issue(f.key)} disabled={!!busy}>
                    <FileCheck2 size={14} /> {busy === `issue:${f.key}` ? "Issuing…" : `Issue ${f.label}`}
                  </Button>
                ))}
              </div>
              {report.status !== "final" && (
                <p className="mt-2 text-xs text-ink-faint">Files of a report that isn't final are marked as drafts on every page.</p>
              )}
            </Card>
          ) : (
            <Card title="Issue a file" subtitle="Kept files are records of a report version.">
              <p className="text-sm text-ink-muted">The demo workspace is read-only: download the sample report instead.</p>
            </Card>
          )}
        </div>
      )}

      {report.permissions.issue && (
        <Card title="Issued files" bodyClassName="p-0">
          {files.error && <ErrorState message={files.error.message} requestId={files.error.requestId} onRetry={files.reload} />}
          {!files.data && !files.error && <Skeleton className="m-4 h-24" />}
          {files.data && files.data.length === 0 && <p className="px-5 py-6 text-sm text-ink-faint">No files issued yet.</p>}
          {files.data && files.data.length > 0 && (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="text-left text-xs text-ink-faint">
                  <tr>
                    <th className="px-4 py-2 font-medium">File</th>
                    <th className="px-4 py-2 font-medium">Report version</th>
                    <th className="px-4 py-2 text-right font-medium">Size</th>
                    <th className="px-4 py-2 font-medium">Issued</th>
                    <th className="px-4 py-2 font-medium">
                      <span className="sr-only">Actions</span>
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line/60">
                  {files.data.map((a) => (
                    <tr key={a.id}>
                      <td className="max-w-xs px-4 py-2">
                        <span className="flex items-center gap-1.5 text-ink">
                          {a.contains_restricted && <Lock size={12} className="text-sev-high" aria-label="Holds restricted evidence" />}
                          <span className="truncate">{a.filename}</span>
                        </span>
                        <span className="block truncate font-mono text-[10px] text-ink-faint" title={`SHA-256 ${a.sha256}`}>
                          SHA-256 {a.sha256.slice(0, 16)}…
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-4 py-2 text-ink-muted">
                        v{a.report_version} · {REPORT_STATUS_LABEL[a.report_status]} · {a.findings_count} findings
                      </td>
                      <td className="whitespace-nowrap px-4 py-2 text-right text-ink-muted">{formatBytes(a.size_bytes)}</td>
                      <td className="whitespace-nowrap px-4 py-2 text-ink-faint" title={a.generated_at}>
                        {fmtRelative(a.generated_at)}
                        {a.generated_by && <span className="block text-[11px]">{a.generated_by}</span>}
                      </td>
                      <td className="whitespace-nowrap px-4 py-2 text-right">
                        {a.can_download && (
                          <Button
                            size="sm"
                            variant="ghost"
                            aria-label={`Download ${a.filename}`}
                            disabled={!!busy}
                            onClick={() =>
                              run(`dl:${a.id}`, async () => {
                                const { blob, filename } = await reports.download(a.id);
                                saveBlob(blob, filename);
                              })
                            }
                          >
                            <Download size={13} />
                          </Button>
                        )}
                        {a.can_delete && (
                          <Button
                            size="sm"
                            variant="ghost"
                            aria-label={`Delete ${a.filename}`}
                            disabled={!!busy}
                            onClick={() => setRemoving(a)}
                          >
                            <Trash2 size={13} />
                          </Button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      )}

      {removing && (
        <Dialog open title="Delete issued file" onClose={() => setRemoving(undefined)}>
          <p className="text-sm text-ink-muted">
            {removing.filename} will be deleted. The audit log keeps its checksum, so a copy sent earlier can still be matched to this
            report version.
          </p>
          <div className="mt-4 flex justify-end gap-2">
            <Button onClick={() => setRemoving(undefined)}>Cancel</Button>
            <Button
              variant="primary"
              disabled={!!busy}
              onClick={() =>
                run(`rm:${removing.id}`, async () => {
                  await reports.removeArtifact(removing.id);
                  setRemoving(undefined);
                  files.reload();
                })
              }
            >
              Delete file
            </Button>
          </div>
        </Dialog>
      )}
    </div>
  );
}
