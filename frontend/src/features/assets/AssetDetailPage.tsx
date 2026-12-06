import { ArrowLeft, ArrowRight, Link2, Pencil, Trash2, Unlink } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link, useNavigate, useParams } from "react-router";

import { assets as api } from "../../api/endpoints";
import type { AssetDetail, AssetRelationshipType } from "../../api/types";
import { Button, Card, EmptyState, ErrorState, Pill, Select, Skeleton } from "../../components/ui";
import { Dialog, Field } from "../../components/ui/form";
import { SearchInput } from "../../components/ui/listing";
import { useAction } from "../../hooks/useAction";
import { useApi } from "../../hooks/useApi";
import { fmtRelative } from "../../lib/format";
import { ENVIRONMENT_LABEL, EXPOSURE_LABEL, RELATIONSHIP_LABEL, SOURCE_LABEL } from "../../lib/labels";
import { FindingsTable } from "../vulnerabilities/FindingsTable";
import { AssetTypeLabel, CriticalityBadge } from "./AssetBadges";

export function AssetDetailPage() {
  const { id = "" } = useParams();
  const res = useApi(`asset:${id}`, (s) => api.get(id, s), { keepPrevious: true });
  if (res.error) {
    return (
      <ErrorState
        message={res.error.status === 404 ? "This asset doesn't exist or you don't have access to it." : res.error.message}
        onRetry={res.error.status === 404 ? undefined : res.reload}
      />
    );
  }
  const a = res.data?.id === id ? res.data : undefined;
  if (!a) return <Skeleton className="h-96 rounded-xl" />;
  return (
    <div className="space-y-5">
      <Header a={a} />
      <div className="grid items-start gap-5 xl:grid-cols-3">
        <div className="space-y-5 xl:col-span-2">
          <Card title="Open findings on this asset" actions={<Link className="text-xs text-accent hover:underline" to={`/vulnerabilities?asset=${a.id}&assessment=${a.assessment_id}`}>All findings →</Link>}>
            <FindingsTable params={{ asset_id: a.id, status: ["open", "confirmed", "retest_required"], page_size: 10 }} compact />
          </Card>
          <Relationships a={a} onChanged={res.reload} />
        </div>
        <Attributes a={a} />
      </div>
    </div>
  );
}

function Header({ a }: { a: AssetDetail }) {
  const navigate = useNavigate();
  const [confirm, setConfirm] = useState(false);
  const del = useAction();
  const linked = del.error?.status === 409 ? (del.error.details as { findings: number; graph_nodes: number }) : undefined;
  const remove = async (detach: boolean) => {
    const ok = await del.run(() => api.remove(a.id, detach).then(() => true));
    if (ok) navigate("/assets", { replace: true });
  };
  const close = () => {
    setConfirm(false);
    del.clearError(); // the next attempt starts from a fresh check
  };
  return (
    <div className="space-y-3">
      <Link to="/assets" className="inline-flex items-center gap-1 text-xs text-ink-muted hover:text-ink">
        <ArrowLeft size={13} /> Assets
      </Link>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="truncate text-xl font-semibold text-ink">{a.name}</h1>
            <CriticalityBadge value={a.business_criticality} />
            {a.exposure === "internet" && <Pill className="text-sev-high">Internet-facing</Pill>}
          </div>
          <p className="mt-1 flex flex-wrap items-center gap-2 text-sm text-ink-muted">
            <AssetTypeLabel type={a.asset_type} /> · <Link className="hover:text-accent" to={`/assessments/${a.assessment_id}`}>{a.assessment_name}</Link>
          </p>
        </div>
        <div className="flex gap-2">
          {a.permissions.edit && (
            <Button onClick={() => navigate(`/assets/${a.id}/edit`)}>
              <Pencil size={14} /> Edit
            </Button>
          )}
          {a.permissions.delete && (
            <Button onClick={() => setConfirm(true)}>
              <Trash2 size={14} /> Delete
            </Button>
          )}
        </div>
      </div>
      <Dialog open={confirm} title="Delete asset" onClose={close}>
        <div className="space-y-4 text-sm text-ink-muted">
          {linked ? (
            <p>
              <span className="font-medium text-ink">{a.name}</span> is linked to {linked.findings} finding(s) and {linked.graph_nodes} attack-graph
              node(s). Deleting it keeps them, without an asset.
            </p>
          ) : (
            <p>
              Delete <span className="font-medium text-ink">{a.name}</span> and its relationships? Findings are never deleted with an asset.
            </p>
          )}
          {del.error && !linked && <ErrorState message={del.error.message} requestId={del.error.requestId} />}
          <div className="flex justify-end gap-2">
            <Button onClick={close}>Cancel</Button>
            <Button className="!border-sev-critical/50 !text-sev-critical" disabled={del.pending} onClick={() => remove(Boolean(linked))}>
              {linked ? "Detach and delete" : "Delete asset"}
            </Button>
          </div>
        </div>
      </Dialog>
    </div>
  );
}

function Attributes({ a }: { a: AssetDetail }) {
  const rows: [string, string][] = [
    ["URL", a.url ?? "—"],
    ["IP address", a.ip_address ?? "—"],
    ["Environment", a.environment ? ENVIRONMENT_LABEL[a.environment] : "—"],
    ["Exposure", EXPOSURE_LABEL[a.exposure]],
    ["Source", SOURCE_LABEL[a.source]],
    ["Last updated", fmtRelative(a.updated_at)],
  ];
  return (
    <Card title="Attributes">
      <dl className="space-y-3">
        {rows.map(([k, v]) => (
          <div key={k}>
            <dt className="text-xs text-ink-faint">{k}</dt>
            <dd className="break-all text-sm text-ink">{v}</dd>
          </div>
        ))}
        <div>
          <dt className="text-xs text-ink-faint">Technology</dt>
          <dd className="mt-1 flex flex-wrap gap-1.5">
            {a.technology.length ? a.technology.map((t) => <Pill key={t}>{t}</Pill>) : <span className="text-sm text-ink">—</span>}
          </dd>
        </div>
        <div>
          <dt className="text-xs text-ink-faint">Description</dt>
          <dd className="whitespace-pre-wrap break-words text-sm text-ink">{a.description ?? "—"}</dd>
        </div>
      </dl>
    </Card>
  );
}

function Relationships({ a, onChanged }: { a: AssetDetail; onChanged: () => void }) {
  const action = useAction();
  const [peerQuery, setPeerQuery] = useState("");
  const peers = useApi(a.permissions.edit ? `asset-peers:${a.assessment_id}:${peerQuery}` : null, (s) =>
    api.list({ assessment_id: a.assessment_id, q: peerQuery || undefined, page_size: 100, sort: "name" }, s),
  );
  const [target, setTarget] = useState("");
  const [direction, setDirection] = useState<"outgoing" | "incoming">("outgoing");
  const [type, setType] = useState<AssetRelationshipType>("hosts");

  const add = async (e: FormEvent) => {
    e.preventDefault();
    if (!target) return;
    const [src, dst] = direction === "outgoing" ? [a.id, target] : [target, a.id];
    if (await action.run(() => api.relate(src, dst, type))) {
      setTarget("");
      onChanged();
    }
  };
  const remove = async (relId: string) => {
    if (await action.run(() => api.unrelate(relId).then(() => true))) onChanged();
  };

  return (
    <Card title="Relationships" subtitle="How this asset connects to others in the assessment">
      {action.error && (
        <div className="mb-3">
          <ErrorState message={action.error.message} requestId={action.error.requestId} />
        </div>
      )}
      {a.relationships.length === 0 ? (
        <EmptyState icon={<Link2 size={20} />} title="No relationships yet" />
      ) : (
        <ul className="divide-y divide-line/60">
          {a.relationships.map((r) => (
            <li key={r.id} className="flex items-center gap-2 py-2.5 text-sm">
              {r.direction === "outgoing" ? (
                <>
                  <span className="text-ink">This asset</span>
                  <span className="text-ink-faint">{RELATIONSHIP_LABEL[r.relationship_type]}</span>
                  <ArrowRight size={13} className="text-ink-faint" />
                  <Link className="font-medium text-ink hover:text-accent" to={`/assets/${r.other.id}`}>{r.other.name}</Link>
                </>
              ) : (
                <>
                  <Link className="font-medium text-ink hover:text-accent" to={`/assets/${r.other.id}`}>{r.other.name}</Link>
                  <span className="text-ink-faint">{RELATIONSHIP_LABEL[r.relationship_type]}</span>
                  <ArrowRight size={13} className="text-ink-faint" />
                  <span className="text-ink">this asset</span>
                </>
              )}
              {a.permissions.edit && (
                <Button variant="ghost" size="sm" className="ml-auto" aria-label={`Remove relationship with ${r.other.name}`} onClick={() => remove(r.id)} disabled={action.pending}>
                  <Unlink size={14} />
                </Button>
              )}
            </li>
          ))}
        </ul>
      )}
      {a.permissions.edit && (
        <form onSubmit={add} className="mt-4 flex flex-wrap items-end gap-2 border-t border-line/60 pt-4">
          <Field label="Direction" htmlFor="rel-dir">
            <Select id="rel-dir" value={direction} onChange={(e) => setDirection(e.target.value as "outgoing" | "incoming")}>
              <option value="outgoing">This asset …</option>
              <option value="incoming">… this asset</option>
            </Select>
          </Field>
          <Field label="Relationship" htmlFor="rel-type">
            <Select id="rel-type" value={type} onChange={(e) => setType(e.target.value as AssetRelationshipType)}>
              {Object.entries(RELATIONSHIP_LABEL).map(([k, v]) => (
                <option key={k} value={k}>
                  {v}
                </option>
              ))}
            </Select>
          </Field>
          <Field label="Other asset" htmlFor="rel-target" className="min-w-[12rem] flex-1">
            <Select id="rel-target" className="w-full" value={target} onChange={(e) => setTarget(e.target.value)}>
              <option value="">Choose…</option>
              {(peers.data?.items ?? [])
                .filter((p) => p.id !== a.id)
                .map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
            </Select>
          </Field>
          <Button type="submit" variant="primary" disabled={!target || action.pending}>
            <Link2 size={14} /> Link
          </Button>
          {((peers.data?.total ?? 0) > 100 || peerQuery) && (
            <div className="basis-full">
              <SearchInput label="Filter assets" placeholder="Filter the asset list…" value={peerQuery} onChange={setPeerQuery} />
            </div>
          )}
        </form>
      )}
    </Card>
  );
}
