import { ArrowDown, ArrowUp, Bot, PencilLine, RotateCcw } from "lucide-react";
import { useMemo, useState } from "react";

import { reports } from "../../api/endpoints";
import type { ReportDetail, ReportSection, SectionInput, SectionKey } from "../../api/types";
import { Button, Card } from "../../components/ui";
import { TextArea, TextInput } from "../../components/ui/form";
import { AIDraftDialog } from "./AIDraftDialog";
import type { EditorProps } from "./ReportEditorPage";
import { SourceBadge } from "./reportBadges";
import { useReportDirty } from "./reportMeta";

interface Draft {
  key: SectionKey;
  enabled: boolean;
  title: string; // "" = the default title
  body: string; // "" = the template text
  ai_reviewed: boolean | null;
}

const fromReport = (sections: ReportSection[]): Draft[] =>
  sections.map((s) => ({
    key: s.key,
    enabled: s.enabled,
    title: s.title !== s.default_title ? s.title : "",
    body: s.body ?? "",
    ai_reviewed: s.source === "ai" ? !!s.ai_reviewed : null,
  }));

const same = (a: Draft[], b: Draft[]) => JSON.stringify(a) === JSON.stringify(b);

/** The section tree: turn sections on or off, order them, edit titles and texts. */
export function SectionsTab({ report, apply, busy, onDirty }: EditorProps) {
  const saved = useMemo(() => fromReport(report.sections), [report.sections]);
  // Edits are compared with the version they started from, not with the
  // latest copy: the server may normalise what it stores.
  const [baseline, setBaseline] = useState({ version: report.version, drafts: saved });
  const [draft, setDraft] = useState<Draft[]>(saved);
  const [aiFor, setAiFor] = useState<ReportSection>();
  const dirty = !same(draft, baseline.drafts);
  const editable = report.permissions.edit && report.status !== "final";
  const meta = useMemo(() => Object.fromEntries(report.sections.map((s) => [s.key, s])), [report.sections]);

  useReportDirty(onDirty, "sections", dirty);

  // A newer version arrived: take it, unless there are unsaved edits. If the
  // change left the sections alone (settings, findings, status), the edits
  // carry over to the new version; otherwise they are kept, and saving them
  // is refused as a conflict with a reload button. (Our own save resets the
  // form itself, from the copy the server returned.)
  if (report.version !== baseline.version) {
    if (!dirty) {
      setBaseline({ version: report.version, drafts: saved });
      setDraft(saved);
    } else if (same(saved, baseline.drafts)) {
      setBaseline({ version: report.version, drafts: saved });
    }
  }

  const update = (key: SectionKey, patch: Partial<Draft>) => setDraft((d) => d.map((s) => (s.key === key ? { ...s, ...patch } : s)));
  const movable = draft.filter((s) => meta[s.key]?.kind !== "part" && s.key !== "cover").map((s) => s.key);
  const move = (key: SectionKey, delta: -1 | 1) =>
    setDraft((d) => {
      const i = movable.indexOf(key);
      const j = i + delta;
      if (i < 0 || j < 0 || j >= movable.length) return d;
      const other = movable[j]!;
      const out = [...d];
      const a = out.findIndex((s) => s.key === key);
      const b = out.findIndex((s) => s.key === other);
      [out[a], out[b]] = [out[b]!, out[a]!];
      return out;
    });

  async function save() {
    const sections: SectionInput[] = draft.map((s) => ({
      key: s.key,
      enabled: s.key === "cover" ? true : s.enabled,
      title: s.title.trim() || null,
      body: s.body.trim() ? s.body : null,
      ...(s.ai_reviewed !== null ? { ai_reviewed: s.ai_reviewed } : {}),
    }));
    let stored: ReportDetail | undefined;
    const ok = await apply(async () => (stored = await reports.update(report.id, { base_version: baseline.version, sections })));
    if (ok && stored) {
      // Take what the server stored (it may normalise), whatever renders first.
      const drafts = fromReport(stored.sections);
      setBaseline({ version: stored.version, drafts });
      setDraft(drafts);
    }
  }

  const main = draft.filter((s) => meta[s.key]?.kind !== "part");
  const parts = draft.filter((s) => meta[s.key]?.kind === "part");

  return (
    <div className="space-y-4">
      <p className="text-sm text-ink-muted">
        Sections appear in this order. Empty texts use the template wording shown in grey, which follows the report settings (client,
        recipients); tables and figures are filled in from the assessment when the report is exported.
      </p>
      <ol className="space-y-3">
        {main.map((s) => {
          const m = meta[s.key]!;
          const pos = movable.indexOf(s.key);
          const narrative = m.kind === "narrative";
          return (
            <li key={s.key}>
              <Card className={s.enabled || s.key === "cover" ? "" : "opacity-60"} bodyClassName="p-4">
                <div className="flex flex-wrap items-center gap-2">
                  {s.key !== "cover" && (
                    <input
                      type="checkbox"
                      checked={s.enabled}
                      disabled={!editable}
                      onChange={(e) => update(s.key, { enabled: e.target.checked })}
                      aria-label={`Include ${m.default_title}`}
                    />
                  )}
                  {s.key === "cover" || !editable ? (
                    <span className="text-sm font-medium text-ink">{s.title || m.default_title}</span>
                  ) : (
                    <TextInput
                      aria-label={`Title of ${m.default_title}`}
                      className="h-8 max-w-sm"
                      value={s.title}
                      placeholder={m.default_title}
                      maxLength={200}
                      onChange={(e) => update(s.key, { title: e.target.value })}
                    />
                  )}
                  <SourceBadge source={m.source} reviewed={m.ai_reviewed} />
                  <span className="ml-auto flex items-center gap-1">
                    {editable && pos >= 0 && (
                      <>
                        <Button
                          size="sm"
                          variant="ghost"
                          aria-label={`Move ${m.default_title} up`}
                          disabled={pos === 0}
                          onClick={() => move(s.key, -1)}
                        >
                          <ArrowUp size={13} />
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          aria-label={`Move ${m.default_title} down`}
                          disabled={pos === movable.length - 1}
                          onClick={() => move(s.key, 1)}
                        >
                          <ArrowDown size={13} />
                        </Button>
                      </>
                    )}
                  </span>
                </div>
                <p className="mt-1 text-xs text-ink-faint">{m.help}</p>
                {s.key !== "cover" && (narrative || s.body || editable) && (
                  <div className="mt-2">
                    {editable ? (
                      <TextArea
                        aria-label={`Text of ${m.default_title}`}
                        className={narrative ? "min-h-[7rem]" : "min-h-[3.5rem]"}
                        value={s.body}
                        maxLength={20000}
                        placeholder={m.default_body ?? (narrative ? "Write this section…" : "Optional text shown above the table.")}
                        onChange={(e) => update(s.key, { body: e.target.value })}
                      />
                    ) : (
                      <p className="whitespace-pre-wrap text-sm text-ink-muted">{s.body || m.default_body || "—"}</p>
                    )}
                    {editable && (
                      <div className="mt-1.5 flex flex-wrap items-center gap-2">
                        {s.body && m.default_body && (
                          <Button size="sm" variant="ghost" onClick={() => update(s.key, { body: "", ai_reviewed: null })}>
                            <RotateCcw size={12} /> Use the template text
                          </Button>
                        )}
                        {!s.body && m.default_body && (
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={() => update(s.key, { body: m.default_body ?? "", ai_reviewed: null })}
                          >
                            <PencilLine size={12} /> Edit the template text
                          </Button>
                        )}
                        {m.ai_types.length > 0 && (
                          <Button
                            size="sm"
                            variant="ghost"
                            disabled={dirty || busy}
                            title={dirty ? "Save or undo your changes first." : undefined}
                            onClick={() => setAiFor(m)}
                          >
                            <Bot size={12} /> Insert AI draft
                          </Button>
                        )}
                        {m.source === "ai" && s.ai_reviewed !== null && (
                          <label className="flex items-center gap-1.5 text-xs text-ink">
                            <input
                              type="checkbox"
                              checked={s.ai_reviewed}
                              onChange={(e) => update(s.key, { ai_reviewed: e.target.checked })}
                            />
                            I have reviewed this AI draft
                          </label>
                        )}
                      </div>
                    )}
                  </div>
                )}
              </Card>
            </li>
          );
        })}
      </ol>

      {parts.length > 0 && (
        <Card title="In each detailed finding" bodyClassName="p-4">
          <div className="flex flex-wrap gap-4">
            {parts.map((s) => (
              <label key={s.key} className="flex items-center gap-2 text-sm text-ink">
                <input
                  type="checkbox"
                  checked={s.enabled}
                  disabled={!editable}
                  onChange={(e) => update(s.key, { enabled: e.target.checked })}
                />
                {meta[s.key]!.default_title}
              </label>
            ))}
          </div>
          <p className="mt-2 text-xs text-ink-faint">Description, remediation and references are always shown for every finding.</p>
        </Card>
      )}

      {editable && (
        <div className="sticky bottom-0 flex items-center justify-end gap-2 border-t border-line bg-navy-950/90 py-3 backdrop-blur">
          {dirty && <span className="mr-auto text-xs text-ink-muted">Unsaved changes</span>}
          <Button disabled={!dirty || busy} onClick={() => setDraft(baseline.drafts)}>
            Undo changes
          </Button>
          <Button variant="primary" disabled={!dirty || busy} onClick={save}>
            Save sections
          </Button>
        </div>
      )}

      {aiFor && (
        <AIDraftDialog
          report={report}
          target={{ section: aiFor.key }}
          label={aiFor.title}
          onClose={() => setAiFor(undefined)}
          onPick={(analysisId) =>
            apply(() => reports.aiDraft(report.id, { base_version: report.version, analysis_id: analysisId, section: aiFor.key }))
          }
        />
      )}
    </div>
  );
}
