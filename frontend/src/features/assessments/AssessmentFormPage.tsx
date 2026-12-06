import { ArrowLeft } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link, useNavigate, useParams } from "react-router";

import { assessments as api } from "../../api/endpoints";
import type { AssessmentDetail, AssessmentInput, AssessmentStatus, AssessmentType, EnvironmentName } from "../../api/types";
import { Button, Card, ErrorState, Select, Skeleton } from "../../components/ui";
import { Field, TextArea, TextInput } from "../../components/ui/form";
import { useAuth } from "../../app/AuthContext";
import { useAction } from "../../hooks/useAction";
import { useApi } from "../../hooks/useApi";
import { ASSESSMENT_STATUS_LABEL, ASSESSMENT_TYPE_LABEL, ENVIRONMENT_LABEL } from "../../lib/labels";
import { EMPTY, validateAssessment, type FormState } from "./validation";

function fromDetail(a: AssessmentDetail): FormState {
  return {
    name: a.name,
    client_name: a.client_name,
    application_name: a.application_name ?? "",
    assessment_type: a.assessment_type,
    environment: a.environment,
    status: a.status,
    start_date: a.start_date ?? "",
    end_date: a.end_date ?? "",
    scope: a.scope ?? "",
    description: a.description ?? "",
  };
}

function toInput(f: FormState): AssessmentInput {
  const opt = (s: string) => (s.trim() ? s.trim() : null);
  return {
    name: f.name.trim(),
    client_name: f.client_name.trim(),
    application_name: opt(f.application_name),
    assessment_type: f.assessment_type as AssessmentType,
    environment: f.environment,
    status: f.status,
    start_date: f.start_date || null,
    end_date: f.end_date || null,
    scope: opt(f.scope),
    description: opt(f.description),
  };
}

/** Only send what changed, so PATCH never overwrites concurrent edits to other fields. */
function diff(before: AssessmentInput, after: AssessmentInput): Partial<AssessmentInput> {
  const out: Record<string, unknown> = {};
  for (const k of Object.keys(after) as (keyof AssessmentInput)[]) if (before[k] !== after[k]) out[k] = after[k];
  return out as Partial<AssessmentInput>;
}

export function AssessmentFormPage() {
  const { id } = useParams();
  const { me } = useAuth();
  const editing = Boolean(id);
  const existing = useApi(id ? `assessment:${id}` : null, (s) => api.get(id!, s));
  if (!editing && me && !me.permissions.create_assessment) {
    return <ErrorState message="Only administrators and security managers can create assessments." />;
  }
  if (editing && existing.error) return <ErrorState message={existing.error.message} onRetry={existing.reload} />;
  if (editing && !existing.data) return <Skeleton className="h-96 rounded-xl" />;
  if (existing.data && !existing.data.permissions.edit) {
    return <ErrorState message="You do not have permission to edit this assessment." />;
  }
  return <AssessmentForm key={id ?? "new"} existing={existing.data} />;
}

function AssessmentForm({ existing }: { existing?: AssessmentDetail }) {
  const navigate = useNavigate();
  const [form, setForm] = useState<FormState>(existing ? fromDetail(existing) : EMPTY);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const { run, pending, error } = useAction();
  const archivedLock = existing?.status === "archived";

  const set = <K extends keyof FormState>(k: K, v: FormState[K]) => {
    setForm((f) => ({ ...f, [k]: v }));
    if (errors[k]) {
      setErrors((prev) => {
        const next = { ...prev };
        delete next[k];
        return next;
      });
    }
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const local = validateAssessment(form);
    setErrors(local);
    if (Object.keys(local).length) return;
    const input = toInput(form);
    const result = await run(() => {
      if (!existing) return api.create(input);
      const changes = diff(toInput(fromDetail(existing)), input);
      return Object.keys(changes).length ? api.update(existing.id, changes) : Promise.resolve(existing);
    });
    if (result) navigate(`/assessments/${result.id}`);
  };

  const serverErrors = error?.fieldErrors ?? {};
  const err = (k: string) => errors[k] ?? serverErrors[k];
  const back = existing ? `/assessments/${existing.id}` : "/assessments";

  return (
    <form onSubmit={submit} noValidate className="mx-auto max-w-3xl space-y-5">
      <div>
        <Link to={back} className="inline-flex items-center gap-1 text-xs text-ink-muted hover:text-ink">
          <ArrowLeft size={13} /> {existing ? existing.name : "Assessments"}
        </Link>
        <h1 className="mt-2 text-xl font-semibold text-ink">{existing ? "Edit assessment" : "New assessment"}</h1>
      </div>

      {archivedLock && (
        <p className="rounded-lg border border-sev-medium/30 bg-sev-medium/5 px-4 py-3 text-sm text-ink-muted" role="note">
          This assessment is archived and read-only. Change its status to edit the other fields.
        </p>
      )}
      {error && !Object.keys(serverErrors).length && <ErrorState message={error.message} requestId={error.requestId} />}
      {error && Object.keys(serverErrors).length > 0 && <ErrorState message="Please fix the highlighted fields." />}

      <Card title="Engagement">
        <fieldset disabled={archivedLock} className="grid gap-4 sm:grid-cols-2">
          <Field label="Assessment name" htmlFor="name" required error={err("name")} className="sm:col-span-2">
            <TextInput id="name" value={form.name} invalid={!!err("name")} maxLength={200} onChange={(e) => set("name", e.target.value)} />
          </Field>
          <Field label="Client or organization" htmlFor="client_name" required error={err("client_name")}>
            <TextInput id="client_name" value={form.client_name} invalid={!!err("client_name")} maxLength={200} onChange={(e) => set("client_name", e.target.value)} />
          </Field>
          <Field label="Application name" htmlFor="application_name" error={err("application_name")}>
            <TextInput id="application_name" value={form.application_name} maxLength={200} onChange={(e) => set("application_name", e.target.value)} />
          </Field>
          <Field label="Assessment type" htmlFor="assessment_type" required error={err("assessment_type")}>
            <Select id="assessment_type" className="w-full" value={form.assessment_type} aria-invalid={!!err("assessment_type") || undefined} onChange={(e) => set("assessment_type", e.target.value as AssessmentType)}>
              <option value="">Choose…</option>
              {Object.entries(ASSESSMENT_TYPE_LABEL).map(([k, v]) => (
                <option key={k} value={k}>
                  {v}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="Environment" htmlFor="environment" error={err("environment")}>
            <Select id="environment" className="w-full" value={form.environment} onChange={(e) => set("environment", e.target.value as EnvironmentName)}>
              {Object.entries(ENVIRONMENT_LABEL).map(([k, v]) => (
                <option key={k} value={k}>
                  {v}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="Start date" htmlFor="start_date" error={err("start_date")}>
            <TextInput id="start_date" type="date" value={form.start_date} onChange={(e) => set("start_date", e.target.value)} />
          </Field>
          <Field label="End date" htmlFor="end_date" error={err("end_date")}>
            <TextInput id="end_date" type="date" value={form.end_date} invalid={!!err("end_date")} onChange={(e) => set("end_date", e.target.value)} />
          </Field>
        </fieldset>
        <div className="mt-4 grid gap-4 sm:grid-cols-2">
          <Field label="Status" htmlFor="status" error={err("status")}>
            <Select id="status" className="w-full" value={form.status} onChange={(e) => set("status", e.target.value as AssessmentStatus)}>
              {Object.entries(ASSESSMENT_STATUS_LABEL).map(([k, v]) => (
                <option key={k} value={k}>
                  {v}
                </option>
              ))}
            </Select>
          </Field>
        </div>
      </Card>

      <Card title="Scope and description">
        <fieldset disabled={archivedLock} className="space-y-4">
          <Field label="Scope" htmlFor="scope" error={err("scope")} hint="In-scope targets, exclusions and rules of engagement. Only authorized systems.">
            <TextArea id="scope" rows={5} value={form.scope} invalid={!!err("scope")} onChange={(e) => set("scope", e.target.value)} />
          </Field>
          <Field label="Description" htmlFor="description" error={err("description")}>
            <TextArea id="description" rows={4} value={form.description} invalid={!!err("description")} onChange={(e) => set("description", e.target.value)} />
          </Field>
        </fieldset>
      </Card>

      <div className="flex justify-end gap-2">
        <Button onClick={() => navigate(back)} disabled={pending}>
          Cancel
        </Button>
        <Button type="submit" variant="primary" disabled={pending}>
          {pending ? "Saving…" : existing ? "Save changes" : "Create assessment"}
        </Button>
      </div>
    </form>
  );
}
