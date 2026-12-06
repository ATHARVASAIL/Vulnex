import clsx from "clsx";

import type { ImportStatus } from "../../api/types";
import { IMPORT_STATUS_CLASS, IMPORT_STATUS_LABEL } from "../../lib/labels";

export function ImportStatusBadge({ status }: { status: ImportStatus }) {
  return (
    <span className={clsx("inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium ring-1 ring-inset", IMPORT_STATUS_CLASS[status])}>
      {IMPORT_STATUS_LABEL[status]}
    </span>
  );
}
