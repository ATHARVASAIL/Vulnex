import { Bot, Lock } from "lucide-react";

import { reports } from "../../api/endpoints";
import type { PreviewBlock, PreviewFinding, ReportDetail, ReportPreview } from "../../api/types";
import { EmptyState, ErrorState, SeverityBadge, Skeleton } from "../../components/ui";
import { useApi } from "../../hooks/useApi";

function Blocks({ blocks }: { blocks: PreviewBlock[] }) {
  const out: JSX.Element[] = [];
  let list: string[] = [];
  const flush = (k: number) => {
    if (list.length)
      out.push(
        <ul key={`ul${k}`} className="my-1 list-disc pl-5">
          {list.map((t, i) => (
            <li key={i}>{t}</li>
          ))}
        </ul>,
      );
    list = [];
  };
  blocks.forEach((b, i) => {
    if (b.kind === "li") list.push(b.text);
    else {
      flush(i);
      out.push(
        <p key={i} className="my-1">
          {b.text}
        </p>,
      );
    }
  });
  flush(blocks.length);
  return <>{out}</>;
}

function Finding({ f, p }: { f: PreviewFinding; p: ReportPreview }) {
  const rows: [string, string | null][] = [
    ["CVSS", f.cvss_score != null ? `${f.cvss_score} (CVSS ${f.cvss_version ?? ""})` : null],
    ["Vector", f.cvss_vector],
    ["CWE", f.cwe],
    ["OWASP", f.owasp],
    ["Status", f.status],
    ["Asset", f.asset],
    ["Endpoint", [f.method, f.endpoint].filter(Boolean).join(" ") || null],
    ["Parameter", f.parameter],
    ["Contextual priority", f.priority],
    ["Merged duplicates", f.merged.join(", ") || null],
  ];
  const part = (title: string, b: PreviewBlock[], ai: boolean) => (
    <div className="mt-2">
      <h4 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide text-ink-faint">
        {title}
        {ai && <Bot size={11} aria-label="AI-assisted" />}
      </h4>
      {b.length ? <Blocks blocks={b} /> : <p className="text-ink-faint">Not recorded.</p>}
    </div>
  );
  return (
    <article className="border-t border-line/60 pt-3">
      <h3 className="flex flex-wrap items-center gap-2 font-semibold text-ink">
        <SeverityBadge severity={f.severity_key} />
        {f.ref} · {f.title}
      </h3>
      {f.severity_override && <p className="text-xs text-ink-faint">Severity set by the analyst; it differs from the CVSS rating.</p>}
      <dl className="mt-2 grid grid-cols-[9rem_1fr] gap-x-3 gap-y-0.5 text-xs">
        {rows
          .filter(([, v]) => v)
          .map(([k, v]) => (
            <div key={k} className="contents">
              <dt className="text-ink-faint">{k}</dt>
              <dd className="break-words text-ink-muted">{v}</dd>
            </div>
          ))}
      </dl>
      {part("Description", f.description, f.ai_fields.includes("description"))}
      {p.parts.includes("reproduction") && part("Reproduction steps", f.reproduction, false)}
      {p.parts.includes("business_impact") && part("Business impact", f.impact, f.ai_fields.includes("business_impact"))}
      {part("Remediation", f.remediation, f.ai_fields.includes("remediation"))}
      {f.references.length > 0 && (
        <div className="mt-2">
          <h4 className="text-xs font-semibold uppercase tracking-wide text-ink-faint">References</h4>
          <ul className="list-disc pl-5">
            {f.references.map((r) => (
              <li key={r} className="break-all">
                {r}
              </li>
            ))}
          </ul>
        </div>
      )}
      {p.parts.includes("evidence") && f.evidence.length > 0 && (
        <div className="mt-2 space-y-2">
          <h4 className="text-xs font-semibold uppercase tracking-wide text-ink-faint">Technical evidence</h4>
          {f.evidence.map((e) => (
            <div key={e.id}>
              <p className="flex items-center gap-1.5 text-xs font-medium text-ink">
                {e.restricted && <Lock size={11} className="text-sev-high" aria-label="Restricted" />}
                {e.type_label}: {e.title}
                {e.via_ref && <span className="font-normal text-ink-faint">(recorded on merged duplicate {e.via_ref})</span>}
              </p>
              {e.text != null && (
                <pre className="mt-1 max-h-60 overflow-auto whitespace-pre-wrap break-all rounded-lg bg-navy-950 p-2 font-mono text-[11px] text-ink-muted">
                  {e.text}
                </pre>
              )}
              {e.kind === "image" && !e.note && <p className="text-xs text-ink-faint">Image embedded in the PDF and Word files.</p>}
              {e.note && <p className="text-xs text-ink-faint">{e.note}</p>}
            </div>
          ))}
        </div>
      )}
    </article>
  );
}

/** Shown while another tab holds edits that are not saved yet. */
export function UnsavedNote() {
  return (
    <p role="note" className="rounded-lg border border-sev-medium/30 bg-sev-medium/5 px-3 py-2 text-xs text-ink-muted">
      You have unsaved changes in another tab. This shows the saved version of the report.
    </p>
  );
}

/** The report as the exported files will show it (images only in the files). */
export function PreviewTab({ report, unsaved = false }: { report: ReportDetail; unsaved?: boolean }) {
  const res = useApi(report.permissions.export ? `report-preview:${report.id}:${report.version}` : null, (s) =>
    reports.preview(report.id, s),
  );
  if (!report.permissions.export)
    return (
      <EmptyState title="Preview not available">
        Testers, reviewers, leads and managers of this assessment can preview and export reports.
      </EmptyState>
    );
  if (res.error) return <ErrorState message={res.error.message} requestId={res.error.requestId} onRetry={res.reload} />;
  if (!res.data) return <Skeleton className="h-96" />;
  const p = res.data;
  const m = p.meta;
  return (
    <div className="mx-auto max-w-4xl space-y-6 rounded-xl border border-line bg-navy-900/60 p-6 text-sm text-ink-muted">
      {unsaved && <UnsavedNote />}
      {p.warnings.length > 0 && (
        <ul className="rounded-lg border border-sev-medium/30 bg-sev-medium/5 px-3 py-2 text-xs">
          {p.warnings.map((w) => (
            <li key={w}>{w}</li>
          ))}
        </ul>
      )}
      <header className="border-b border-line pb-4">
        <p className="text-[11px] font-semibold uppercase tracking-wider text-sev-critical">{m.classification}</p>
        <h2 className="mt-1 text-2xl font-semibold text-ink">{m.title}</h2>
        <p className="text-ink-muted">
          {m.type_label} · {m.client} · {m.report_date} · version {m.document_version}
        </p>
        {m.watermark && (
          <p className="mt-1 text-xs font-medium text-sev-high">
            {m.changed_since_final
              ? "Changed since it was approved as final. Exported files are marked “changed since approval”."
              : `${m.status_label} — not final. Exported files are marked as such.`}
          </p>
        )}
      </header>
      {p.sections
        .filter((s) => s.key !== "cover")
        .map((s) => (
          <section key={s.key} aria-label={s.title}>
            <h3 className="flex items-center gap-2 text-base font-semibold text-ink">
              {s.title}
              {s.ai && <Bot size={13} aria-label="AI-assisted" className="text-ink-faint" />}
            </h3>
            {s.key === "executive_summary" && <p className="my-1">{p.key_figures}</p>}
            {s.key === "conclusion" && s.blocks.length === 0 && <p className="my-1">{p.conclusion_figures}</p>}
            <Blocks blocks={s.blocks} />
            {s.key === "statistics" && (
              <p className="mt-1 flex flex-wrap gap-2">
                {(Object.keys(p.stats.by_severity) as (keyof typeof p.stats.by_severity)[]).map((k) => (
                  <SeverityBadge key={k} severity={k} count={p.stats.by_severity[k]} />
                ))}
              </p>
            )}
            {s.key === "findings_summary" && (
              <ul className="mt-1 space-y-0.5">
                {p.findings.map((f) => (
                  <li key={f.id} className="flex items-center gap-2">
                    <SeverityBadge severity={f.severity_key} /> {f.ref} · {f.title}{" "}
                    <span className="text-xs text-ink-faint">{f.status}</span>
                  </li>
                ))}
              </ul>
            )}
            {s.key === "findings" && (
              <div className="space-y-4">
                {p.findings.length === 0 && <p>No findings are included in this report.</p>}
                {p.findings.map((f) => (
                  <Finding key={f.id} f={f} p={p} />
                ))}
              </div>
            )}
            {s.key === "attack_paths" && (
              <div className="mt-1 space-y-2">
                {p.paths.items.length === 0 && <p>No potential attack path runs through the findings in this report.</p>}
                {p.paths.items.map((path, i) => (
                  <div key={i}>
                    <p className="text-xs font-medium text-ink">
                      Path {i + 1}: {path.status}
                    </p>
                    <ul className="list-disc pl-5 text-xs">
                      {path.steps.map((st, j) => (
                        <li key={j}>{st}</li>
                      ))}
                    </ul>
                  </div>
                ))}
              </div>
            )}
            {s.key === "remediation" && p.remediation.length > 0 && (
              <ol className="mt-1 list-decimal pl-5">
                {p.remediation.map((r) => (
                  <li key={r.ref}>
                    <span className="text-ink">
                      {r.ref} · {r.title}
                    </span>{" "}
                    — {r.remediation}
                  </li>
                ))}
              </ol>
            )}
            {s.key === "retest_results" && p.retest.length > 0 && (
              <ul className="mt-1 space-y-0.5">
                {p.retest.map((r) => (
                  <li key={r.ref}>
                    {r.ref} · {r.title}: <span className="text-ink">{r.status}</span>
                    {r.changed && ` (${r.changed}${r.by ? `, ${r.by}` : ""})`}
                  </li>
                ))}
              </ul>
            )}
            {["assets", "risk_distribution", "scope"].includes(s.key) && (
              <p className="text-xs text-ink-faint">Shown as a table in the exported files.</p>
            )}
          </section>
        ))}
      {p.ai_note && <p className="border-t border-line pt-3 text-xs text-ink-faint">{p.ai_note}</p>}
    </div>
  );
}
