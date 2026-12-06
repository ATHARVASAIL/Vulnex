import { ArrowLeft } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";

import { assets as api } from "../../api/endpoints";
import type { AssetDetail, AssetInput, AssetType, Criticality, EnvironmentName, Exposure } from "../../api/types";
import { useWorkspace } from "../../app/WorkspaceContext";
import { Button, Card, EmptyState, ErrorState, Select, Skeleton } from "../../components/ui";
import { Field, TextArea, TextInput } from "../../components/ui/form";
import { useAction } from "../../hooks/useAction";
import { useApi } from "../../hooks/useApi";
import { useAssessmentChoices } from "../../hooks/useAssessmentChoices";
import { bannerMessage, mapListErrors } from "../../lib/formErrors";
import { ASSET_TYPE_LABEL, CRITICALITY_LABEL, ENVIRONMENT_LABEL, EXPOSURE_LABEL } from "../../lib/labels";
import { validateAsset, type FormState } from "./validation";

const URL_TYPES: AssetType[] = ["web_application", "api", "endpoint"];

export function AssetFormPage() {
  const { id } = useParams();
  const existing = useApi(id ? `asset:${id}` : null, (s) => api.get(id!, s));
  if (id && existing.error) return <ErrorState message={existing.error.message} onRetry={existing.reload} />;
  if (id && !existing.data) return <Skeleton className="h-96 rounded-xl" />;
  if (existing.data && !existing.data.permissions.edit) return <ErrorState message="You cannot edit this asset." />;
  return <AssetForm key={id ?? "new"} existing={existing.data} />;
}

function toState(a?: AssetDetail, assessmentId = ""): FormState {
  return {
    assessment_id: a?.assessment_id ?? assessmentId,
    name: a?.name ?? "",
    asset_type: a?.asset_type ?? "",
    environment: a?.environment ?? "",
    url: a?.url ?? "",
    ip_address: a?.ip_address ?? "",
    technology: (a?.technology ?? []).join(", "),
    business_criticality: a?.business_criticality ?? "medium",
    exposure: a?.exposure ?? "unknown",
    description: a?.description ?? "",
  };
}

function toInput(f: FormState): AssetInput {
  const opt = (s: string) => s.trim() || null;
  return {
    name: f.name.trim(),
    asset_type: f.asset_type as AssetType,
    environment: (f.environment || null) as EnvironmentName | null,
    url: opt(f.url),
    ip_address: opt(f.ip_address),
    technology: f.technology.split(",").map((t) => t.trim()).filter(Boolean),
    business_criticality: f.business_criticality,
    exposure: f.exposure,
    description: opt(f.description),
  };
}

function AssetForm({ existing }: { existing?: AssetDetail }) {
  const navigate = useNavigate();
  const [sp] = useSearchParams();
  const { current } = useWorkspace();
  const choices = useAssessmentChoices(existing ? undefined : current?.id);
  const writable = choices.items.filter((a) => a.permissions.manage_assets);
  const [form, setForm] = useState<FormState>(toState(existing, sp.get("assessment") ?? ""));
  const [errors, setErrors] = useState<Record<string, string>>({});
  const { run, pending, error } = useAction();
  const set = <K extends keyof FormState>(k: K, v: FormState[K]) => setForm((f) => ({ ...f, [k]: v }));

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const local = validateAsset(form, !existing);
    setErrors(local);
    if (Object.keys(local).length) return;
    const input = toInput(form);
    const result = await run(() => (existing ? api.update(existing.id, input) : api.create(form.assessment_id, input)));
    if (result) navigate(`/assets/${result.id}`);
  };
  const server = mapListErrors(error?.fieldErrors ?? {}, "technology", "Technology");
  const err = (k: string) => errors[k] ?? server[k];
  const back = existing ? `/assets/${existing.id}` : "/assets";

  if (!existing && choices.data && writable.length === 0) {
    return <EmptyState title="You can't add assets to any assessment">Testers, leads and managers of an active assessment can add assets.</EmptyState>;
  }
  return (
    <form onSubmit={submit} noValidate className="mx-auto max-w-3xl space-y-5">
      <div>
        <Link to={back} className="inline-flex items-center gap-1 text-xs text-ink-muted hover:text-ink">
          <ArrowLeft size={13} /> {existing ? existing.name : "Assets"}
        </Link>
        <h1 className="mt-2 text-xl font-semibold text-ink">{existing ? "Edit asset" : "Add asset"}</h1>
      </div>
      {error && <ErrorState message={bannerMessage(error.message, server, Object.keys(form))} requestId={error.requestId} />}
      {error?.status === 409 && typeof (error.details as { existing_asset_id?: string })?.existing_asset_id === "string" && (
        <p className="text-sm">
          <Link className="text-accent hover:underline" to={`/assets/${(error.details as { existing_asset_id: string }).existing_asset_id}`}>
            Open the existing asset
          </Link>
        </p>
      )}
      <Card title="Identity">
        <div className="grid gap-4 sm:grid-cols-2">
          {!existing && (
            <Field label="Assessment" htmlFor="assessment_id" required error={err("assessment_id")} className="sm:col-span-2">
              <Select id="assessment_id" className="w-full" value={form.assessment_id} onChange={(e) => set("assessment_id", e.target.value)}>
                <option value="">Choose…</option>
                {writable.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name}
                  </option>
                ))}
              </Select>
            </Field>
          )}
          <Field label="Asset type" htmlFor="asset_type" required error={err("asset_type")}>
            <Select id="asset_type" className="w-full" value={form.asset_type} onChange={(e) => set("asset_type", e.target.value as AssetType)}>
              <option value="">Choose…</option>
              {Object.entries(ASSET_TYPE_LABEL).map(([k, v]) => (
                <option key={k} value={k}>
                  {v}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="Name" htmlFor="name" required error={err("name")} hint={form.asset_type === "domain" || form.asset_type === "subdomain" ? "e.g. portal.example.com" : undefined}>
            <TextInput id="name" value={form.name} maxLength={512} invalid={!!err("name")} onChange={(e) => set("name", e.target.value)} />
          </Field>
          {(URL_TYPES.includes(form.asset_type as AssetType) || form.url) && (
            <Field label="URL" htmlFor="url" error={err("url")} className="sm:col-span-2" hint="Credentials in URLs are rejected.">
              <TextInput id="url" value={form.url} maxLength={2048} invalid={!!err("url")} placeholder="https://" onChange={(e) => set("url", e.target.value)} />
            </Field>
          )}
          <Field label="IP address" htmlFor="ip_address" error={err("ip_address")}>
            <TextInput id="ip_address" value={form.ip_address} maxLength={64} invalid={!!err("ip_address")} onChange={(e) => set("ip_address", e.target.value)} />
          </Field>
          <Field label="Environment" htmlFor="environment">
            <Select id="environment" className="w-full" value={form.environment} onChange={(e) => set("environment", e.target.value as EnvironmentName)}>
              <option value="">Not specified</option>
              {Object.entries(ENVIRONMENT_LABEL).map(([k, v]) => (
                <option key={k} value={k}>
                  {v}
                </option>
              ))}
            </Select>
          </Field>
        </div>
      </Card>
      <Card title="Risk context">
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Business criticality" htmlFor="business_criticality">
            <Select id="business_criticality" className="w-full" value={form.business_criticality} onChange={(e) => set("business_criticality", e.target.value as Criticality)}>
              {Object.entries(CRITICALITY_LABEL).map(([k, v]) => (
                <option key={k} value={k}>
                  {v}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="Exposure" htmlFor="exposure">
            <Select id="exposure" className="w-full" value={form.exposure} onChange={(e) => set("exposure", e.target.value as Exposure)}>
              {Object.entries(EXPOSURE_LABEL).map(([k, v]) => (
                <option key={k} value={k}>
                  {v}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="Technology" htmlFor="technology" error={err("technology")} hint="Comma-separated, e.g. React, Spring Boot, PostgreSQL" className="sm:col-span-2">
            <TextInput id="technology" value={form.technology} invalid={!!err("technology")} onChange={(e) => set("technology", e.target.value)} />
          </Field>
          <Field label="Description" htmlFor="description" error={err("description")} className="sm:col-span-2">
            <TextArea id="description" rows={4} value={form.description} onChange={(e) => set("description", e.target.value)} />
          </Field>
        </div>
      </Card>
      <div className="flex justify-end gap-2">
        <Button onClick={() => navigate(back)} disabled={pending}>
          Cancel
        </Button>
        <Button type="submit" variant="primary" disabled={pending}>
          {pending ? "Saving…" : existing ? "Save changes" : "Add asset"}
        </Button>
      </div>
    </form>
  );
}
