import {
  AlertOctagon,
  Bug,
  Boxes,
  DoorOpen,
  Globe,
  KeyRound,
  Link2,
  Server,
  ShieldHalf,
  Target,
  UserRound,
  Webhook,
  type LucideIcon,
} from "lucide-react";

import type { Confidence, GraphNodeType, GraphRelationshipType, RelationshipOrigin } from "../../api/types";
import type { ValidationStatus } from "../../lib/severity";

export const NODE_TYPES: GraphNodeType[] = [
  "entry_point",
  "domain",
  "host",
  "asset",
  "api",
  "endpoint",
  "user_role",
  "auth_boundary",
  "trust_boundary",
  "vulnerability",
  "sensitive_resource",
  "impact",
];

export const NODE_TYPE_LABEL: Record<GraphNodeType, string> = {
  entry_point: "Entry point",
  asset: "Asset",
  host: "Host",
  domain: "Domain",
  api: "API",
  endpoint: "Endpoint",
  user_role: "User role",
  vulnerability: "Vulnerability",
  sensitive_resource: "Sensitive resource",
  auth_boundary: "Authentication boundary",
  trust_boundary: "Trust boundary",
  impact: "Business impact",
};

export const NODE_ICON: Record<GraphNodeType, LucideIcon> = {
  entry_point: DoorOpen,
  asset: Boxes,
  host: Server,
  domain: Globe,
  api: Webhook,
  endpoint: Link2,
  user_role: UserRound,
  vulnerability: Bug,
  sensitive_resource: Target,
  auth_boundary: KeyRound,
  trust_boundary: ShieldHalf,
  impact: AlertOctagon,
};

export const RELATIONSHIP_TYPES: GraphRelationshipType[] = [
  "reaches",
  "authenticates_as",
  "exploits",
  "escalates_to",
  "exposes",
  "grants_access_to",
  "trusts",
  "crosses_boundary",
  "leads_to",
];

export const REL_LABEL: Record<GraphRelationshipType, string> = {
  reaches: "reaches",
  authenticates_as: "authenticates as",
  exploits: "exploits",
  escalates_to: "escalates to",
  exposes: "exposes",
  grants_access_to: "grants access to",
  trusts: "trusts",
  crosses_boundary: "crosses boundary",
  leads_to: "leads to",
};

export const CONFIDENCE_LABEL: Record<Confidence, string> = { high: "High", medium: "Medium", low: "Low" };

export const ORIGIN_LABEL: Record<RelationshipOrigin, string> = {
  analyst: "Analyst",
  rule: "VULNEX rule",
  ai: "AI suggestion",
  importer: "Importer",
};

/** Hex values: React Flow and the SVG export draw edges as SVG, where CSS
 *  variables are not resolved. Matches --val-* in styles/index.css. */
export const STATUS_HEX: Record<ValidationStatus, string> = {
  evidence_confirmed: "#2DD4BF",
  analyst_validated: "#38BDF8",
  ai_suggested: "#A78BFA",
  unverified: "#94A3B8",
};

/** Status is never shown by colour alone: line pattern and width differ too. */
export const EDGE_STYLE: Record<ValidationStatus, { width: number; dash?: string; tag: string }> = {
  evidence_confirmed: { width: 3, tag: "confirmed" },
  analyst_validated: { width: 2, tag: "validated" },
  ai_suggested: { width: 2, dash: "8 5", tag: "AI" },
  unverified: { width: 1.5, dash: "2 5", tag: "unverified" },
};

export const EXPLANATION_MIN = 10;
export const VALIDATION_NOTE_MIN = 10;
