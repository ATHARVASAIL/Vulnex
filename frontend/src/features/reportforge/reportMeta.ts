import { FileSpreadsheet, FileText, FileType2, type LucideIcon } from "lucide-react";

import { useEffect } from "react";

import { ApiError } from "../../api/client";
import type { AIAnalysisType, FindingField, ReportFormat, ReportStatus } from "../../api/types";
import type { EditorProps } from "./ReportEditorPage";

export const REPORT_STATUS_LABEL: Record<ReportStatus, string> = {
  draft: "Draft",
  in_review: "In review",
  final: "Final",
};

export const REPORT_STATUS_CLASS: Record<ReportStatus, string> = {
  draft: "border-line text-ink-muted",
  in_review: "border-sev-medium/40 bg-sev-medium/10 text-sev-medium",
  final: "border-accent/40 bg-accent/10 text-accent",
};

export const FORMATS: { key: ReportFormat; label: string; icon: LucideIcon; hint: string }[] = [
  { key: "pdf", label: "PDF", icon: FileText, hint: "For reading and sending" },
  { key: "docx", label: "Word", icon: FileType2, hint: "For further editing" },
  { key: "xlsx", label: "Excel", icon: FileSpreadsheet, hint: "One row per finding" },
];

export const FIELD_LABEL: Record<FindingField, string> = {
  description: "Description",
  reproduction_steps: "Reproduction steps",
  business_impact: "Business impact",
  remediation: "Remediation",
};

export const AI_TYPE_LABEL: Record<AIAnalysisType, string> = {
  explanation: "Explanation",
  technical_impact: "Technical impact",
  business_impact: "Business impact",
  correlation: "Correlation",
  attack_path: "Attack path",
  remediation: "Remediation",
  validation_tests: "Validation tests",
  prioritization: "Prioritisation",
  executive_summary: "Executive summary",
  retest: "Retest",
};

/** A 409 caused by someone else saving first (the report version moved on). */
export function isVersionConflict(e: unknown): boolean {
  return e instanceof ApiError && e.status === 409 && /since you opened it|changed while/i.test(e.message);
}

/** Tell the editor that `part` holds unsaved edits while `dirty`; cleared on unmount. */
export function useReportDirty(onDirty: EditorProps["onDirty"], part: string, dirty: boolean) {
  useEffect(() => {
    onDirty?.(part, dirty);
  }, [onDirty, part, dirty]);
  useEffect(() => () => onDirty?.(part, false), [onDirty, part]);
}
