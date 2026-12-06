import type { AssetType, Criticality, EnvironmentName, Exposure } from "../../api/types";

export interface FormState {
  assessment_id: string;
  name: string;
  asset_type: AssetType | "";
  environment: EnvironmentName | "";
  url: string;
  ip_address: string;
  technology: string;
  business_criticality: Criticality;
  exposure: Exposure;
  description: string;
}

export function validateAsset(f: FormState, creating: boolean): Record<string, string> {
  const e: Record<string, string> = {};
  if (creating && !f.assessment_id) e.assessment_id = "Choose an assessment.";
  if (!f.name.trim()) e.name = "Name is required.";
  if (!f.asset_type) e.asset_type = "Choose a type.";
  if (f.url.trim() && !/^https?:\/\//i.test(f.url.trim())) e.url = "URL must start with http:// or https://.";
  if (f.asset_type === "ip_address" && !f.ip_address.trim() && !/^[0-9a-f:.]+$/i.test(f.name.trim())) {
    e.ip_address = "An IP address asset needs an IP address.";
  }
  const tech = f.technology.split(",").map((t) => t.trim()).filter(Boolean);
  if (tech.length > 25) e.technology = "At most 25 technologies.";
  else if (tech.some((t) => t.length > 60)) e.technology = "Each technology must be at most 60 characters.";
  return e;
}
