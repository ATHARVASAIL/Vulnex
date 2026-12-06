import {
  Boxes,
  BrainCircuit,
  ClipboardList,
  FileText,
  FolderLock,
  LayoutDashboard,
  Network,
  Plug,
  Settings,
  ShieldAlert,
  Users,
  type LucideIcon,
} from "lucide-react";

/** Highest phase whose modules are built. Modules above it show a placeholder. */
export const BUILT_PHASE = 12;

export interface ModuleDef {
  key: string;
  path: string;
  label: string;
  icon: LucideIcon;
  /** Phase in which the module becomes functional; 1 = available now. */
  phase: number;
  summary: string;
  capabilities: string[];
  /** Part of the module that already works elsewhere in the app. */
  availableNow?: { text: string; to: string; link: string };
}

/** Single route table: the sidebar and the router are both generated from it. */
export const MODULES: ModuleDef[] = [
  {
    key: "overview",
    path: "/",
    label: "Overview",
    icon: LayoutDashboard,
    phase: 1,
    summary: "Workspace-wide security posture computed from assessment data.",
    capabilities: [],
  },
  {
    key: "assessments",
    path: "/assessments",
    label: "Assessments",
    icon: ClipboardList,
    phase: 2,
    summary: "Create and run assessments with their own isolated assets, findings, evidence and reports.",
    capabilities: [
      "Assessment name, client, application, type, environment, scope and dates",
      "Assigned testers with per-assessment roles",
      "Status workflow from planned to archived",
      "Activity history per assessment",
    ],
  },
  {
    key: "assets",
    path: "/assets",
    label: "Asset Intelligence",
    icon: Boxes,
    phase: 3,
    summary: "Centralized inventory of domains, hosts, applications, APIs and cloud resources.",
    capabilities: [
      "Manual asset creation and authorized imports",
      "Business criticality and exposure classification",
      "Visual asset relationship map",
      "No discovery or scanning is performed by VULNEX",
    ],
  },
  {
    key: "vulnerabilities",
    path: "/vulnerabilities",
    label: "Vulnerability Management",
    icon: ShieldAlert,
    phase: 3,
    summary: "VulnIQ — normalized, deduplicated findings from every supported source.",
    capabilities: [
      "Common vulnerability schema with CVSS, CWE and OWASP mapping",
      "Status workflow: open, confirmed, false positive, accepted risk, fixed, retest, closed",
      "File imports: Burp XML/JSON, Nmap XML, Nuclei JSON/JSONL, OpenAPI JSON/YAML, CSV",
      "Duplicate suggestions on meaningful attributes, not title alone; reversible merges; correlation groups",
      "Contextual risk score with every factor shown, next to the untouched official CVSS; business priority P1–P4",
      "Risk acceptance with justification, expiry, renewal and history",
    ],
  },
  {
    key: "attack-graph",
    path: "/attack-graph",
    label: "Attack Graph",
    icon: Network,
    phase: 6,
    summary: "AttackGraph AI — evidence-backed potential attack paths.",
    capabilities: [
      "Interactive graph: zoom, pan, search, severity/asset/status filters and path highlighting",
      "Every relationship has a type, explanation, evidence, confidence and validation status",
      "Evidence-confirmed, analyst-validated, AI-suggested and unverified relationships look different",
      "Drawn from the assessment's own records by explained rules; export as PNG or SVG",
    ],
  },
  {
    key: "ai-analyst",
    path: "/ai-analyst",
    label: "AI Security Analyst",
    icon: BrainCircuit,
    phase: 7,
    summary: "Claude-powered analysis grounded in this assessment's findings and evidence.",
    capabilities: [
      "Explanations, impact analysis, correlation, remediation and retest guidance",
      "Cites finding and evidence IDs; separates facts from hypotheses",
      "Never fabricates requests, responses or exploitation",
      "Server-side API key, token limits and cost controls",
    ],
  },
  {
    key: "evidence",
    path: "/evidence",
    label: "Evidence Library",
    icon: FolderLock,
    phase: 9,
    summary: "Requests, responses, screenshots, logs, notes and documents — versioned and access-controlled.",
    capabilities: [
      "Upload files or paste text; type, size and content-signature checks; random storage names",
      "Preview text and images; attach to findings and attack-graph relationships",
      "Every change keeps the previous version; analyst comments",
      "Credentials masked on display; restricted evidence and audited reveal",
    ],
  },
  {
    key: "reportforge",
    path: "/reports",
    label: "ReportForge",
    icon: FileText,
    phase: 10,
    summary: "Professional VAPT reports from selected findings, exported as PDF, DOCX or XLSX.",
    capabilities: [
      "Executive, technical, web, API, network, mobile, retest, summary and custom reports",
      "Editable sections and per-report wording; AI drafts must be reviewed before a report is final",
      "Only findings you select are included; false positives and merged duplicates never are",
      "Draft, review and final workflow; issued files are kept with their checksum",
    ],
  },
  {
    key: "integrations",
    path: "/integrations",
    label: "Integrations",
    icon: Plug,
    phase: 11,
    summary: "File imports from Burp Suite, Nmap, Nuclei, OpenAPI and CSV — no live connections.",
    capabilities: [
      "Step-by-step export instructions for each tool",
      "Clearly labelled as file import — no live connections are claimed",
      "Administrators can turn a tool's imports off for the workspace",
    ],
  },
  {
    key: "team",
    path: "/team",
    label: "Team Management",
    icon: Users,
    phase: 11,
    summary: "People, roles, assessment assignments and the audit log.",
    capabilities: [
      "Roles: Administrator, Security Manager, Security Analyst, Read-only Viewer",
      "Temporary passwords, sign-out everywhere, deactivation",
      "Audit log of every change, with CSV export",
    ],
  },
  {
    key: "settings",
    path: "/settings",
    label: "Settings",
    icon: Settings,
    phase: 2,
    summary: "Workspace, authentication and AI configuration.",
    capabilities: ["Workspace profile", "Session and password policy", "AI model, token budget and cost controls"],
  },
];
