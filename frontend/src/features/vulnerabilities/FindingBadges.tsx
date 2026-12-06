import clsx from "clsx";

import type { FindingStatus } from "../../api/types";
import { FINDING_STATUS_LABEL } from "../../lib/severity";

const STATUS_CLASS: Record<FindingStatus, string> = {
  open: "text-sev-high ring-sev-high/30 bg-sev-high/10",
  confirmed: "text-sev-critical ring-sev-critical/30 bg-sev-critical/10",
  retest_required: "text-sev-medium ring-sev-medium/30 bg-sev-medium/10",
  fixed: "text-sev-low ring-sev-low/30 bg-sev-low/10",
  closed: "text-ink-muted ring-line-strong",
  false_positive: "text-ink-faint ring-line",
  accepted_risk: "text-val-ai ring-val-ai/30 bg-val-ai/10",
};

export function StatusBadge({ status }: { status: FindingStatus }) {
  return (
    <span
      className={clsx("inline-flex whitespace-nowrap rounded-md px-2 py-0.5 text-xs font-medium ring-1 ring-inset", STATUS_CLASS[status])}
    >
      {FINDING_STATUS_LABEL[status]}
    </span>
  );
}
