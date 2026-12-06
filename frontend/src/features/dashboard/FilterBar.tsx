import clsx from "clsx";
import { Search, X } from "lucide-react";
import { useEffect, useState } from "react";

import type { AssessmentOption, Bucket } from "../../api/types";
import { Button, Select } from "../../components/ui";
import { FINDING_STATUSES, FINDING_STATUS_LABEL, SEVERITIES, SEVERITY_CLASS, SEVERITY_LABEL, type Severity } from "../../lib/severity";
import { RANGE_PRESETS, isFiltered, type FilterState, type RangeKey } from "./filters";

interface Props {
  state: FilterState;
  update: (patch: Partial<FilterState>) => void;
  reset: () => void;
  assessments: AssessmentOption[];
}

export function FilterBar({ state, update, reset, assessments }: Props) {
  // Debounced search. `pushed` is the last value this input sent to the URL:
  // the URL only overwrites the input when it changes for another reason
  // (back button, shared link), never when it merely echoes our own push —
  // otherwise keystrokes typed during the round-trip would be lost.
  const [q, setQ] = useState(state.q);
  const [pushed, setPushed] = useState(state.q);
  if (state.q !== pushed) {
    setPushed(state.q);
    setQ(state.q);
  }
  useEffect(() => {
    if (q === pushed) return;
    const t = window.setTimeout(() => {
      setPushed(q);
      update({ q });
    }, 300);
    return () => window.clearTimeout(t);
  }, [q, pushed, update]);

  const clearAll = () => {
    // Cancel any pending search push so Clear really clears.
    setQ("");
    setPushed("");
    reset();
  };

  const toggleSeverity = (s: Severity) =>
    update({ severity: state.severity.includes(s) ? state.severity.filter((x) => x !== s) : [...state.severity, s] });

  const invalidRange = state.range === "custom" && state.from && state.to && state.from > state.to;

  return (
    <div className="space-y-3 rounded-xl border border-line bg-navy-900/60 p-3">
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-[14rem] flex-1">
          <Search size={15} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-ink-faint" />
          <input
            type="search"
            value={q}
            maxLength={200}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search findings, CWE, endpoints, assets…"
            aria-label="Search findings"
            className="h-9 w-full rounded-lg border border-line bg-navy-850 pl-9 pr-3 text-sm text-ink placeholder:text-ink-faint hover:border-line-strong focus:border-accent/60"
          />
        </div>
        <Select aria-label="Assessment" value={state.assessment} onChange={(e) => update({ assessment: e.target.value })} className="max-w-[18rem]">
          <option value="">All assessments</option>
          {assessments.map((a) => (
            <option key={a.id} value={a.id}>
              {a.name}
            </option>
          ))}
        </Select>
        <Select aria-label="Finding status" value={state.status} onChange={(e) => update({ status: e.target.value })}>
          <option value="">All statuses</option>
          <option value="active">Active (open, confirmed, retest)</option>
          {FINDING_STATUSES.map((s) => (
            <option key={s} value={s}>
              {FINDING_STATUS_LABEL[s]}
            </option>
          ))}
        </Select>
        <Select aria-label="Date range" value={state.range} onChange={(e) => update({ range: e.target.value as RangeKey })}>
          {Object.entries(RANGE_PRESETS).map(([k, v]) => (
            <option key={k} value={k}>
              {v.label}
            </option>
          ))}
        </Select>
        {state.range === "custom" && (
          <div className="flex items-center gap-1.5">
            <input
              type="date"
              aria-label="From date"
              value={state.from}
              onChange={(e) => update({ from: e.target.value })}
              className="h-9 rounded-lg border border-line bg-navy-850 px-2 text-sm text-ink [color-scheme:dark]"
            />
            <span className="text-ink-faint">–</span>
            <input
              type="date"
              aria-label="To date"
              value={state.to}
              onChange={(e) => update({ to: e.target.value })}
              className="h-9 rounded-lg border border-line bg-navy-850 px-2 text-sm text-ink [color-scheme:dark]"
            />
          </div>
        )}
        <Select aria-label="Trend granularity" value={state.bucket} onChange={(e) => update({ bucket: e.target.value as Bucket })}>
          <option value="day">Daily</option>
          <option value="week">Weekly</option>
          <option value="month">Monthly</option>
        </Select>
        <Button variant="ghost" size="sm" onClick={clearAll} disabled={!isFiltered(state) && !q}>
          <X size={14} /> Clear
        </Button>
      </div>
      <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Severity filter">
        <span className="mr-1 text-xs text-ink-faint">Severity</span>
        {SEVERITIES.map((s) => {
          const on = state.severity.includes(s);
          const c = SEVERITY_CLASS[s];
          return (
            <button
              key={s}
              type="button"
              aria-pressed={on}
              onClick={() => toggleSeverity(s)}
              className={clsx(
                "inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium ring-1 ring-inset transition-colors",
                on ? clsx(c.bg, c.text, c.ring) : "text-ink-muted ring-line hover:text-ink hover:ring-line-strong",
              )}
            >
              <span className={clsx("h-1.5 w-1.5 rounded-full", c.dot)} />
              {SEVERITY_LABEL[s]}
            </button>
          );
        })}
        {invalidRange && <span className="ml-2 text-xs text-sev-critical">“From” must be on or before “To”.</span>}
      </div>
    </div>
  );
}
