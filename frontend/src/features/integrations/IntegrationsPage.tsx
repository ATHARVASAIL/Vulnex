import { ChevronDown, ChevronRight, Download, FileUp, Plug, Unplug } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";

import { ApiError, apiUrl } from "../../api/client";
import { integrations } from "../../api/endpoints";
import type { Integration } from "../../api/types";
import { useWorkspace } from "../../app/WorkspaceContext";
import { Button, Card, ErrorState, Pill, Skeleton } from "../../components/ui";
import { useApi } from "../../hooks/useApi";
import { fmtNumber, fmtRelative } from "../../lib/format";

/** Integrations (Phase 11): the tools VULNEX takes results from. All are file imports. */
export function IntegrationsPage() {
  const { current } = useWorkspace();
  const list = useApi(current ? `integrations:${current.id}` : null, (s) => integrations.list(current!.id, s));
  const [items, setItems] = useState<Record<string, Integration>>({});
  const shown = (list.data?.items ?? []).map((i) => items[i.key] ?? i);

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold text-ink">Integrations</h1>
        <p className="mt-1 max-w-3xl text-sm text-ink-muted">
          VULNEX takes results from these tools as <strong className="text-ink">file imports</strong>: you export a file from the tool and
          upload it. VULNEX never connects to a scanner, a scanner's API or a target, and doesn't run scans.
        </p>
      </div>
      <div role="note" className="flex items-start gap-2 rounded-lg border border-line bg-navy-900/60 px-3 py-2 text-xs text-ink-muted">
        <Unplug size={14} className="mt-0.5 shrink-0 text-ink-faint" />
        <span>
          Live integrations: none. Every entry below says "File import" because that is all it does. Imports only ever go into assessments
          you choose, so test only systems you are authorised to test.
        </span>
      </div>
      {list.error && <ErrorState message={list.error.message} requestId={list.error.requestId} onRetry={list.reload} />}
      {!list.data && !list.error && <Skeleton className="h-64" />}
      {list.data && (
        <div className="grid gap-4 lg:grid-cols-2">
          {shown.map((i) => (
            <IntegrationCard
              key={i.key}
              item={i}
              canManage={list.data!.can_manage}
              onChanged={(next) => setItems((x) => ({ ...x, [next.key]: next }))}
            />
          ))}
        </div>
      )}
      {list.data && !list.data.can_manage && (
        <p className="text-xs text-ink-faint">
          {current?.is_demo
            ? "The demo workspace is read-only."
            : "Administrators can turn a tool's imports off for the workspace, for example while its exports are being checked."}
        </p>
      )}
    </div>
  );
}

function IntegrationCard({
  item: i,
  canManage,
  onChanged,
}: {
  item: Integration;
  canManage: boolean;
  onChanged: (i: Integration) => void;
}) {
  const [open, setOpen] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string>();
  const toggle = async () => {
    setPending(true);
    setError(undefined);
    try {
      onChanged(await integrations.setEnabled(i.key, !i.enabled));
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Couldn't change it.");
    } finally {
      setPending(false);
    }
  };
  const s = i.stats;
  return (
    <Card
      title={i.name}
      subtitle={i.vendor}
      actions={
        <span className="flex items-center gap-1.5">
          <Pill className="text-accent">File import</Pill>
          {!i.enabled && <Pill className="text-sev-high">Turned off</Pill>}
        </span>
      }
    >
      <p className="text-sm text-ink-muted">{i.summary}</p>
      <dl className="mt-3 grid grid-cols-3 gap-3 text-sm">
        <div>
          <dt className="text-xs text-ink-faint">Imports</dt>
          <dd className="text-ink">{fmtNumber(s.imports)}</dd>
        </div>
        <div>
          <dt className="text-xs text-ink-faint">Findings created</dt>
          <dd className="text-ink">{fmtNumber(s.findings_created)}</dd>
        </div>
        <div>
          <dt className="text-xs text-ink-faint">Last import</dt>
          <dd className="text-ink">{s.last_import_at ? fmtRelative(s.last_import_at) : "Never"}</dd>
        </div>
      </dl>
      {s.failed > 0 && <p className="mt-1 text-xs text-ink-faint">{s.failed} file(s) couldn't be imported.</p>}
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
        className="mt-3 flex items-center gap-1 text-xs font-medium text-ink-muted hover:text-ink"
      >
        {open ? <ChevronDown size={13} /> : <ChevronRight size={13} />} How to export {i.formats.length > 1 ? "the files" : "the file"}
      </button>
      {open && (
        <div className="mt-2 space-y-3">
          {i.formats.map((f) => (
            <div key={f.importer} className="rounded-lg border border-line bg-navy-850/60 p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-sm font-medium text-ink">{f.label}</span>
                <span className="font-mono text-[11px] text-ink-faint">{f.extensions.join(" ")}</span>
              </div>
              <ol className="mt-2 list-decimal space-y-1 pl-5 text-xs text-ink-muted">
                {f.steps.map((step) => (
                  <li key={step}>{step}</li>
                ))}
              </ol>
              {f.notes.map((n) => (
                <p key={n} className="mt-2 text-xs text-ink-faint">
                  {n}
                </p>
              ))}
              {f.importer === "csv" && (
                <a
                  href={apiUrl("/importers/csv/template")}
                  download
                  className="mt-2 inline-flex items-center gap-1 text-xs text-accent hover:underline"
                >
                  <Download size={12} /> CSV template
                </a>
              )}
            </div>
          ))}
        </div>
      )}
      {error && (
        <p className="mt-2 text-xs text-sev-critical" role="alert">
          {error}
        </p>
      )}
      <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-line pt-3">
        {i.enabled && i.formats[0] ? (
          <Link
            to={`/vulnerabilities/import?importer=${i.formats[0].importer}`}
            className="inline-flex items-center gap-1 text-xs font-medium text-accent hover:underline"
          >
            <FileUp size={13} /> Import a file
          </Link>
        ) : (
          !i.enabled && <span className="text-xs text-ink-faint">Imports from {i.name} are turned off for this workspace.</span>
        )}
        {canManage && (
          <Button size="sm" onClick={toggle} disabled={pending} aria-pressed={i.enabled}>
            <Plug size={13} /> {i.enabled ? "Turn off imports" : "Turn on imports"}
          </Button>
        )}
      </div>
    </Card>
  );
}
