import clsx from "clsx";
import { Route } from "lucide-react";

import type { AttackPathPage } from "../../api/types";
import { Card, EmptyState, ErrorState, SeverityBadge, Skeleton, ValidationBadge } from "../../components/ui";
import { fmtNumber } from "../../lib/format";
import { VALIDATION_META, VALIDATION_STATUSES } from "../../lib/severity";

export function PathsPanel({
  data,
  error,
  onRetry,
  active,
  onPick,
  throughNode,
}: {
  data: AttackPathPage | undefined;
  error?: { message: string; requestId?: string };
  onRetry: () => void;
  active: number | null;
  onPick: (index: number | null) => void;
  throughNode?: { id: string; label: string } | null;
}) {
  if (error) return <ErrorState message={error.message} requestId={error.requestId} onRetry={onRetry} />;
  if (!data) return <Skeleton className="h-48 rounded-xl" />;
  const items = data.items
    .map((p, i) => ({ p, i }))
    .filter(({ p }) => !throughNode || p.node_ids.includes(throughNode.id));
  return (
    <Card
      title={`Potential attack paths (${data.capped ? "≥ " : ""}${fmtNumber(data.total)})`}
      subtitle={
        throughNode
          ? `Through “${throughNode.label}”`
          : "From entry points to sensitive resources, strongest first. A path is only as strong as its weakest relationship."
      }
      bodyClassName="p-0"
    >
      <div className="flex flex-wrap gap-x-3 gap-y-1 border-b border-line/70 px-4 py-2 text-[11px] text-ink-muted">
        {VALIDATION_STATUSES.map((s) => (
          <span key={s}>
            {VALIDATION_META[s].label}: <span className="tabular text-ink">{fmtNumber(data.by_status[s] ?? 0)}</span>
          </span>
        ))}
      </div>
      {items.length === 0 ? (
        <div className="p-4">
          <EmptyState icon={<Route size={20} />} title={throughNode ? "No potential path passes through this node" : "No potential attack paths"}>
            {data.entry_points === 0 || data.sensitive_resources === 0
              ? `Paths need at least one entry point and one sensitive resource (this graph has ${data.entry_points} and ${data.sensitive_resources}).`
              : "A path runs from an entry point to a sensitive resource and passes through at least one weakness (a vulnerability, or an “exploits” / “escalates to” relationship)."}
          </EmptyState>
        </div>
      ) : (
        <ol className="max-h-[26rem] divide-y divide-line/60 overflow-y-auto" aria-label="Potential attack paths">
          {items.map(({ p, i }) => (
            <li key={i}>
              <button
                type="button"
                aria-pressed={active === i}
                onClick={() => onPick(active === i ? null : i)}
                className={clsx(
                  "w-full px-4 py-2.5 text-left transition-colors",
                  active === i ? "bg-accent/10" : "hover:bg-navy-850",
                )}
              >
                <span className="flex flex-wrap items-center gap-2">
                  <ValidationBadge status={p.status} />
                  {p.max_severity && <SeverityBadge severity={p.max_severity} />}
                  <span className="text-xs text-ink-faint">
                    {p.hops} step{p.hops === 1 ? "" : "s"} · {p.findings} finding{p.findings === 1 ? "" : "s"}
                  </span>
                </span>
                <span className="mt-1 block text-xs leading-relaxed text-ink-muted">{p.labels.join("  →  ")}</span>
              </button>
            </li>
          ))}
        </ol>
      )}
      {(data.listed < data.total || data.left_out > 0) && (
        <p className="border-t border-line/70 px-4 py-2 text-[11px] text-ink-faint">
          {data.listed < data.total && `The ${fmtNumber(data.listed)} strongest are listed. `}
          {data.capped && "Counting stopped at the search limit. "}
          {data.left_out > 0 && `${fmtNumber(data.left_out)} node(s) of fixed, closed or false-positive findings are left out.`}
        </p>
      )}
    </Card>
  );
}
