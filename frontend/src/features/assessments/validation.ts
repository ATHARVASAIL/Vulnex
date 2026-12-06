import type { AssessmentStatus, AssessmentType, EnvironmentName } from "../../api/types";

export type FormState = {
  name: string;
  client_name: string;
  application_name: string;
  assessment_type: AssessmentType | "";
  environment: EnvironmentName;
  status: AssessmentStatus;
  start_date: string;
  end_date: string;
  scope: string;
  description: string;
};

export const EMPTY: FormState = {
  name: "",
  client_name: "",
  application_name: "",
  assessment_type: "",
  environment: "production",
  status: "planned",
  start_date: "",
  end_date: "",
  scope: "",
  description: "",
};

const LIMITS = { name: 200, client_name: 200, application_name: 200, scope: 20_000, description: 20_000 };

export function validateAssessment(f: FormState): Record<string, string> {
  const e: Record<string, string> = {};
  if (!f.name.trim()) e.name = "Name is required.";
  if (!f.client_name.trim()) e.client_name = "Client or organization is required.";
  if (!f.assessment_type) e.assessment_type = "Choose an assessment type.";
  for (const [k, max] of Object.entries(LIMITS)) {
    if ((f[k as keyof FormState] as string).length > max) e[k] = `Must be at most ${max.toLocaleString()} characters.`;
  }
  if (f.start_date && f.end_date && f.end_date < f.start_date) e.end_date = "End date must be on or after the start date.";
  return e;
}
