import { useCallback, useMemo } from "react";
import { useSearchParams } from "react-router";

import type { Bucket, DashboardFilters } from "../../api/types";
import { daysAgo, isoDate } from "../../lib/format";
import { FINDING_STATUSES, SEVERITIES, type FindingStatus, type Severity } from "../../lib/severity";

export const RANGE_PRESETS = {
  "7d": { label: "Last 7 days", days: 7 },
  "30d": { label: "Last 30 days", days: 30 },
  "90d": { label: "Last 90 days", days: 90 },
  "1y": { label: "Last 12 months", days: 365 },
  all: { label: "All time", days: null },
  custom: { label: "Custom range", days: null },
} as const;
export type RangeKey = keyof typeof RANGE_PRESETS;

export const ACTIVE_STATUSES: FindingStatus[] = ["open", "confirmed", "retest_required"];

/** UI filter state — everything lives in the URL so views are shareable. */
export interface FilterState {
  assessment: string;
  severity: Severity[];
  status: string; // "" | "active" | FindingStatus
  q: string;
  range: RangeKey;
  from: string;
  to: string;
  bucket: Bucket;
}

const isSeverity = (s: string): s is Severity => (SEVERITIES as readonly string[]).includes(s);
const isStatus = (s: string): s is FindingStatus => (FINDING_STATUSES as readonly string[]).includes(s);

export function parseFilterState(sp: URLSearchParams): FilterState {
  const range = (sp.get("range") ?? "all") as RangeKey;
  const bucket = sp.get("bucket");
  const status = sp.get("status") ?? "";
  return {
    assessment: sp.get("assessment") ?? "",
    severity: (sp.get("severity") ?? "").split(",").filter(isSeverity),
    status: status === "active" || isStatus(status) ? status : "",
    q: sp.get("q") ?? "",
    range: range in RANGE_PRESETS ? range : "all",
    from: sp.get("from") ?? "",
    to: sp.get("to") ?? "",
    bucket: bucket === "day" || bucket === "month" ? bucket : "week",
  };
}

export function toApiFilters(s: FilterState, today: Date = new Date()): DashboardFilters {
  let date_from: string | undefined;
  let date_to: string | undefined;
  const preset = RANGE_PRESETS[s.range];
  if (preset.days !== null) {
    date_from = daysAgo(preset.days - 1, today);
    date_to = isoDate(today);
  } else if (s.range === "custom") {
    date_from = s.from || undefined;
    date_to = s.to || undefined;
  }
  return {
    assessment_id: s.assessment || undefined,
    severity: s.severity.length ? s.severity : undefined,
    status: s.status === "active" ? ACTIVE_STATUSES : s.status ? [s.status as FindingStatus] : undefined,
    q: s.q.trim() || undefined,
    date_from,
    date_to,
    bucket: s.bucket,
  };
}

export function isFiltered(s: FilterState): boolean {
  return Boolean(s.assessment || s.severity.length || s.status || s.q || s.range !== "all");
}

export function useFilterState() {
  const [sp, setSp] = useSearchParams();
  const state = useMemo(() => parseFilterState(sp), [sp]);

  const update = useCallback(
    (patch: Partial<FilterState>) => {
      setSp(
        (prev) => {
          const next = { ...parseFilterState(prev), ...patch };
          const out = new URLSearchParams();
          if (next.assessment) out.set("assessment", next.assessment);
          if (next.severity.length) out.set("severity", next.severity.join(","));
          if (next.status) out.set("status", next.status);
          if (next.q) out.set("q", next.q);
          if (next.range !== "all") out.set("range", next.range);
          if (next.range === "custom") {
            if (next.from) out.set("from", next.from);
            if (next.to) out.set("to", next.to);
          }
          if (next.bucket !== "week") out.set("bucket", next.bucket);
          return out;
        },
        { replace: true },
      );
    },
    [setSp],
  );

  const reset = useCallback(() => setSp(new URLSearchParams(), { replace: true }), [setSp]);
  return { state, update, reset };
}
