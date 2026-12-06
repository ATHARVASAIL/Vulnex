import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import type { Bucket, Dashboard } from "../../api/types";
import { EmptyState } from "../../components/ui";
import { fmtDate } from "../../lib/format";
import { SEVERITIES, SEVERITY_HEX, SEVERITY_LABEL, type Severity } from "../../lib/severity";

const AXIS = { stroke: "rgb(96 111 141)", fontSize: 11, tickLine: false, axisLine: false } as const;
const GRID = "rgb(30 44 72)";

function ChartTooltip({
  active,
  payload,
  label,
  labelFormatter,
}: {
  active?: boolean;
  payload?: { name: string; value: number; color: string }[];
  label?: string;
  labelFormatter?: (l: string) => string;
}) {
  if (!active || !payload?.length) return null;
  const rows = payload.filter((p) => p.value > 0);
  return (
    <div className="rounded-lg border border-line-strong bg-navy-900/95 px-3 py-2 text-xs shadow-card backdrop-blur">
      <div className="mb-1 font-medium text-ink">{labelFormatter && label ? labelFormatter(label) : label}</div>
      {rows.length === 0 && <div className="text-ink-faint">No findings</div>}
      {rows.map((p) => (
        <div key={p.name} className="flex items-center gap-2 text-ink-muted">
          <span className="h-2 w-2 rounded-full" style={{ background: p.color }} />
          <span className="flex-1">{p.name}</span>
          <span className="tabular font-medium text-ink">{p.value}</span>
        </div>
      ))}
    </div>
  );
}

export function TrendChart({ data, bucket }: { data: Dashboard["trend"]; bucket: Bucket }) {
  if (data.length === 0 || data.every((p) => p.total === 0)) {
    return <EmptyState title="No findings in this period">Adjust the date range or filters.</EmptyState>;
  }
  const label = (iso: string) =>
    bucket === "month"
      ? fmtDate(iso, { month: "short", year: "2-digit" })
      : bucket === "week"
        ? `Week of ${fmtDate(iso)}`
        : fmtDate(iso);
  // Draw least severe first so critical sits on top of the stack.
  const order: Severity[] = [...SEVERITIES].reverse();
  return (
    <div className="h-64" role="img" aria-label="Vulnerability trend by severity">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
          <defs>
            {order.map((s) => (
              <linearGradient key={s} id={`g-${s}`} x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor={SEVERITY_HEX[s]} stopOpacity={0.45} />
                <stop offset="100%" stopColor={SEVERITY_HEX[s]} stopOpacity={0.05} />
              </linearGradient>
            ))}
          </defs>
          <CartesianGrid stroke={GRID} strokeDasharray="3 3" vertical={false} />
          <XAxis dataKey="period_start" {...AXIS} tickFormatter={(v: string) => fmtDate(v, bucket === "month" ? { month: "short" } : { month: "short", day: "numeric" })} minTickGap={24} />
          <YAxis {...AXIS} allowDecimals={false} width={40} />
          <Tooltip content={<ChartTooltip labelFormatter={label} />} cursor={{ stroke: "rgb(44 62 98)" }} />
          {order.map((s) => (
            <Area
              key={s}
              type="monotone"
              dataKey={s}
              name={SEVERITY_LABEL[s]}
              stackId="sev"
              stroke={SEVERITY_HEX[s]}
              strokeWidth={1.5}
              fill={`url(#g-${s})`}
              isAnimationActive={false}
            />
          ))}
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}

function binColor(lower: number): string {
  if (lower >= 9) return SEVERITY_HEX.critical;
  if (lower >= 7) return SEVERITY_HEX.high;
  if (lower >= 4) return SEVERITY_HEX.medium;
  if (lower >= 1) return SEVERITY_HEX.low;
  return SEVERITY_HEX.info;
}

export function CvssChart({ dist }: { dist: Dashboard["cvss_distribution"] }) {
  const total = dist.bins.reduce((n, b) => n + b.count, 0);
  if (total === 0) {
    return (
      <EmptyState title="No CVSS scores yet">
        {dist.without_score > 0 ? `${dist.without_score} findings have no CVSS score.` : "Findings with CVSS scores will appear here."}
      </EmptyState>
    );
  }
  return (
    <div className="h-56" role="img" aria-label="Official CVSS score distribution">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={dist.bins} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
          <CartesianGrid stroke={GRID} strokeDasharray="3 3" vertical={false} />
          <XAxis dataKey="label" {...AXIS} interval={0} />
          <YAxis {...AXIS} allowDecimals={false} width={40} />
          <Tooltip
            cursor={{ fill: "rgb(255 255 255 / 0.03)" }}
            content={({ active, payload, label }) =>
              active && payload?.length ? (
                <div className="rounded-lg border border-line-strong bg-navy-900/95 px-3 py-2 text-xs shadow-card">
                  <div className="font-medium text-ink">CVSS {label}</div>
                  <div className="tabular text-ink-muted">{payload[0]?.value} findings</div>
                </div>
              ) : null
            }
          />
          <Bar dataKey="count" radius={[4, 4, 0, 0]} isAnimationActive={false}>
            {dist.bins.map((b) => (
              <Cell key={b.label} fill={binColor(b.lower)} fillOpacity={0.85} />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
