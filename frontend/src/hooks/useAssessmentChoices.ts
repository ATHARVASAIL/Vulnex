import { assessments } from "../api/endpoints";
import type { Assessment } from "../api/types";
import { useApi } from "./useApi";

/** Assessments the user can see in a workspace (max 100, by name), with permissions. */
export function useAssessmentChoices(workspaceId: string | undefined) {
  const res = useApi(workspaceId ? `assessment-choices:${workspaceId}` : null, (s) =>
    assessments.list({ workspace_id: workspaceId, sort: "name", page_size: 100 }, s),
  );
  const items: Assessment[] = res.data?.items ?? [];
  return { ...res, items };
}
