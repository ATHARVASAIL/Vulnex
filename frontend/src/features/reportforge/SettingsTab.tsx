import { useState, type FormEvent } from "react";

import { reports } from "../../api/endpoints";
import type { ReportDetail, ReportSettings } from "../../api/types";
import { Button, Card, Select } from "../../components/ui";
import { Field, TextInput } from "../../components/ui/form";
import type { EditorProps } from "./ReportEditorPage";
import { useReportDirty } from "./reportMeta";

interface Saved {
  version: number;
  title: string;
  settings: ReportSettings;
}

const differs = (a: { title: string; settings: ReportSettings }, b: { title: string; settings: ReportSettings }) =>
  a.title !== b.title || JSON.stringify(a.settings) !== JSON.stringify(b.settings);

/** Title, cover details and export options. */
export function SettingsTab({ report, apply, busy, onDirty }: EditorProps) {
  const [baseline, setBaseline] = useState<Saved>({ version: report.version, title: report.title, settings: report.settings });
  const [title, setTitle] = useState(report.title);
  const [s, setS] = useState<ReportSettings>(report.settings);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const editable = report.permissions.edit && report.status !== "final";
  const set = <K extends keyof ReportSettings>(k: K, v: ReportSettings[K]) => setS((x) => ({ ...x, [k]: v }));
  const dirty = differs({ title, settings: s }, baseline);
  useReportDirty(onDirty, "settings", dirty);

  // Same rule as the sections: a newer version replaces the form unless it
  // holds edits; edits carry over when the change left the settings alone.
  if (report.version !== baseline.version) {
    const latest = { version: report.version, title: report.title, settings: report.settings };
    if (!dirty) {
      setBaseline(latest);
      setTitle(report.title);
      setS(report.settings);
    } else if (!differs(latest, baseline)) {
      setBaseline(latest);
    }
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    const errs: Record<string, string> = {};
    if (!title.trim()) errs.title = "Give the report a title.";
    if (!s.classification.trim()) errs.classification = "Enter a classification, such as Confidential.";
    if (!s.document_version.trim()) errs.document_version = "Enter a document version, such as 1.0.";
    if (!s.report_date) errs.report_date = "Choose the report date.";
    if (s.evidence_chars < 500 || s.evidence_chars > 20000) errs.evidence_chars = "Between 500 and 20,000 characters.";
    setErrors(errs);
    if (Object.keys(errs).length) return;
    let stored: ReportDetail | undefined;
    const ok = await apply(
      async () =>
        (stored = await reports.update(report.id, {
          base_version: baseline.version,
          title: title.trim(),
          settings: {
            ...s,
            client_name: s.client_name.trim(),
            prepared_by: s.prepared_by?.trim() || null,
            prepared_for: s.prepared_for?.trim() || null,
          },
        })),
    );
    if (ok && stored) {
      // Take what the server stored (it trims and normalises), whatever renders first.
      setBaseline({ version: stored.version, title: stored.title, settings: stored.settings });
      setTitle(stored.title);
      setS(stored.settings);
    }
  }

  const text = (
    k: "client_name" | "prepared_by" | "prepared_for" | "classification" | "document_version",
    label: string,
    hint?: string,
  ) => (
    <Field label={label} htmlFor={`rs-${k}`} error={errors[k]} hint={hint}>
      <TextInput
        id={`rs-${k}`}
        value={s[k] ?? ""}
        disabled={!editable}
        maxLength={k === "document_version" ? 20 : 200}
        invalid={!!errors[k]}
        onChange={(e) => set(k, e.target.value)}
      />
    </Field>
  );

  return (
    <form onSubmit={submit} className="space-y-4">
      <Card title="Cover page" bodyClassName="grid gap-4 p-5 sm:grid-cols-2">
        <Field label="Report title" htmlFor="rs-title" error={errors.title} className="sm:col-span-2">
          <TextInput
            id="rs-title"
            value={title}
            disabled={!editable}
            maxLength={200}
            invalid={!!errors.title}
            onChange={(e) => setTitle(e.target.value)}
          />
        </Field>
        {text("client_name", "Client", "Shown on the cover and in the confidentiality statement.")}
        {text("prepared_for", "Prepared for", "The intended recipients, for example the client's security team.")}
        {text("prepared_by", "Prepared by")}
        {text("classification", "Classification", "Printed on every page, for example Confidential.")}
        <Field label="Report date" htmlFor="rs-date" error={errors.report_date}>
          <TextInput
            id="rs-date"
            type="date"
            value={s.report_date}
            disabled={!editable}
            onChange={(e) => set("report_date", e.target.value)}
          />
        </Field>
        {text("document_version", "Document version")}
      </Card>
      <Card title="Content" bodyClassName="grid gap-4 p-5 sm:grid-cols-2">
        <label className="flex items-start gap-2 text-sm text-ink sm:col-span-2">
          <input
            type="checkbox"
            className="mt-1"
            checked={s.include_images}
            disabled={!editable}
            onChange={(e) => set("include_images", e.target.checked)}
          />
          <span>
            Embed screenshots in PDF and Word files
            <span className="block text-xs text-ink-faint">Images are re-encoded and scaled; at most 100 per report.</span>
          </span>
        </label>
        <Field
          label="Characters of text evidence"
          htmlFor="rs-chars"
          error={errors.evidence_chars}
          hint="Longer requests and logs are shortened; the full text stays in VULNEX."
        >
          <TextInput
            id="rs-chars"
            type="number"
            min={500}
            max={20000}
            step={100}
            value={s.evidence_chars}
            disabled={!editable}
            onChange={(e) => set("evidence_chars", Number(e.target.value))}
          />
        </Field>
        <Field label="Assets tested" htmlFor="rs-assets" hint="Which assets the “Assets tested” table lists.">
          <Select
            id="rs-assets"
            value={s.assets_scope}
            disabled={!editable}
            onChange={(e) => set("assets_scope", e.target.value as ReportSettings["assets_scope"])}
          >
            <option value="findings">Assets with findings in this report</option>
            <option value="all">Every asset of the assessment</option>
          </Select>
        </Field>
      </Card>
      {editable && (
        <div className="flex justify-end gap-2">
          <Button
            disabled={!dirty || busy}
            onClick={() => {
              setTitle(baseline.title);
              setS(baseline.settings);
              setErrors({});
            }}
          >
            Undo changes
          </Button>
          <Button type="submit" variant="primary" disabled={!dirty || busy}>
            Save settings
          </Button>
        </div>
      )}
    </form>
  );
}
