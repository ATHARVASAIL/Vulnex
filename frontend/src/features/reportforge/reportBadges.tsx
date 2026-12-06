import { Bot, PenLine } from "lucide-react";

import type { ContentSource, ReportStatus } from "../../api/types";
import { Pill } from "../../components/ui";
import { REPORT_STATUS_CLASS, REPORT_STATUS_LABEL } from "./reportMeta";

export function ReportStatusPill({ status }: { status: ReportStatus }) {
  return <Pill className={REPORT_STATUS_CLASS[status]}>{REPORT_STATUS_LABEL[status]}</Pill>;
}

/** Where a section's or field's text comes from. */
export function SourceBadge({ source, reviewed }: { source: ContentSource | null; reviewed?: boolean | null }) {
  if (source === "ai")
    return (
      <Pill className={reviewed ? "border-accent/30 text-accent" : "border-sev-high/40 bg-sev-high/10 text-sev-high"}>
        <Bot size={11} className="mr-1 inline" />
        {reviewed ? "AI draft · reviewed" : "AI draft · needs review"}
      </Pill>
    );
  if (source === "analyst")
    return (
      <Pill>
        <PenLine size={11} className="mr-1 inline" />
        Edited
      </Pill>
    );
  if (source === "template") return <Pill className="text-ink-faint">Template</Pill>;
  return null;
}
