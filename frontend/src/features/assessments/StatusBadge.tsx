import clsx from "clsx";

import type { AssessmentStatus } from "../../api/types";
import { ASSESSMENT_STATUS_CLASS, ASSESSMENT_STATUS_LABEL } from "../../lib/labels";

export function StatusBadge({ status }: { status: AssessmentStatus }) {
  return (
    <span className={clsx("inline-flex items-center rounded-md px-2 py-0.5 text-xs font-medium ring-1 ring-inset", ASSESSMENT_STATUS_CLASS[status])}>
      {ASSESSMENT_STATUS_LABEL[status]}
    </span>
  );
}
