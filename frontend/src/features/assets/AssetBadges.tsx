import clsx from "clsx";

import type { AssetType, Criticality, Exposure } from "../../api/types";
import { ASSET_ICON } from "../../lib/assetIcons";
import { ASSET_TYPE_LABEL, CRITICALITY_CLASS, CRITICALITY_LABEL, EXPOSURE_LABEL } from "../../lib/labels";


export function AssetTypeLabel({ type }: { type: AssetType }) {
  const Icon = ASSET_ICON[type];
  return (
    <span className="inline-flex items-center gap-1.5 text-ink-muted">
      <Icon size={14} className="text-ink-faint" /> {ASSET_TYPE_LABEL[type]}
    </span>
  );
}

export function CriticalityBadge({ value }: { value: Criticality }) {
  return (
    <span className={clsx("inline-flex rounded-md px-2 py-0.5 text-xs font-medium ring-1 ring-inset", CRITICALITY_CLASS[value])}>
      {CRITICALITY_LABEL[value]}
    </span>
  );
}

export function ExposureLabel({ value }: { value: Exposure }) {
  return (
    <span className={clsx("text-xs", value === "internet" ? "font-medium text-sev-high" : "text-ink-muted")}>{EXPOSURE_LABEL[value]}</span>
  );
}
