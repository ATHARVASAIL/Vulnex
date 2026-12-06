"""What ReportForge offers: report types, sections and their default wording.

Pure data and small helpers; no database access. Default texts are honest
templates: they describe what VULNEX knows (scope, dates, how findings were
recorded) and leave claims about the testing itself to the analyst.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from app.models.enums import AIAnalysisType, AssetType, FindingStatus, ReportType


@dataclass(frozen=True)
class SectionSpec:
    key: str
    title: str
    kind: str  # "cover" | "narrative" | "data" | "part" (part of each detailed finding)
    help: str
    # AI analysis types whose output can be inserted as a draft of this section.
    ai_types: tuple[AIAnalysisType, ...] = ()


SECTIONS: tuple[SectionSpec, ...] = (
    SectionSpec(
        "cover", "Cover page", "cover", "Title, client, dates, version and classification."
    ),
    SectionSpec(
        "confidentiality",
        "Confidentiality statement",
        "narrative",
        "Who may read the report and how to handle it.",
    ),
    SectionSpec(
        "executive_summary",
        "Executive summary",
        "narrative",
        "Key figures are added automatically; write the summary for non-technical readers.",
        (AIAnalysisType.EXECUTIVE_SUMMARY,),
    ),
    SectionSpec(
        "scope",
        "Assessment scope",
        "narrative",
        "What was in scope; the assessment's details and in-scope assets are listed after it.",
    ),
    SectionSpec("methodology", "Assessment methodology", "narrative", "How the testing was done."),
    SectionSpec(
        "limitations", "Testing limitations", "narrative", "What the results do not cover."
    ),
    SectionSpec("assets", "Assets tested", "data", "A table of assets, from the assessment."),
    SectionSpec(
        "statistics",
        "Vulnerability statistics",
        "data",
        "Counts of the report's findings by severity and status.",
    ),
    SectionSpec(
        "risk_distribution",
        "Risk distribution",
        "data",
        "Official CVSS severity and VULNEX's saved contextual priority, shown separately.",
    ),
    SectionSpec(
        "findings_summary", "Summary of findings", "data", "One line per finding, in report order."
    ),
    SectionSpec(
        "findings", "Detailed findings", "data", "Every field of each finding in the report."
    ),
    SectionSpec(
        "evidence",
        "Technical evidence",
        "part",
        "Evidence chosen for each finding, masked. Turn off to leave evidence out.",
    ),
    SectionSpec(
        "reproduction",
        "Reproduction steps",
        "part",
        "Each finding's reproduction steps. Turn off to leave them out.",
    ),
    SectionSpec(
        "business_impact",
        "Business impact",
        "part",
        "Each finding's business impact. Turn off to leave it out.",
    ),
    SectionSpec(
        "remediation",
        "Remediation",
        "data",
        "A remediation plan: findings in priority order with their remediation.",
        (AIAnalysisType.REMEDIATION, AIAnalysisType.PRIORITIZATION, AIAnalysisType.RETEST),
    ),
    SectionSpec(
        "attack_paths",
        "Attack path analysis",
        "data",
        "Potential attack paths through the report's findings, with their validation status.",
        (AIAnalysisType.ATTACK_PATH,),
    ),
    SectionSpec(
        "retest_results",
        "Retest results",
        "data",
        "Each finding's current status and its latest status change.",
        (AIAnalysisType.RETEST,),
    ),
    SectionSpec(
        "conclusion",
        "Overall conclusion",
        "narrative",
        "A closing summary; key figures are used when it is left empty.",
        (AIAnalysisType.EXECUTIVE_SUMMARY, AIAnalysisType.PRIORITIZATION),
    ),
)
SECTION_BY_KEY = {s.key: s for s in SECTIONS}
SECTION_KEYS = tuple(s.key for s in SECTIONS)

# Per-finding wording a report may override, and the AI types that can draft it.
FINDING_FIELDS: dict[str, tuple[str, tuple[AIAnalysisType, ...]]] = {
    "description": ("Description", (AIAnalysisType.EXPLANATION,)),
    "reproduction_steps": ("Reproduction steps", ()),
    "business_impact": (
        "Business impact",
        (AIAnalysisType.BUSINESS_IMPACT, AIAnalysisType.TECHNICAL_IMPACT),
    ),
    "remediation": ("Remediation", (AIAnalysisType.REMEDIATION,)),
}

_ALL = set(SECTION_KEYS) - {"retest_results"}
_TECHNICAL = _ALL


@dataclass(frozen=True)
class TypeSpec:
    key: ReportType
    label: str
    description: str
    sections: frozenset[str]
    asset_types: frozenset[AssetType] | None = None  # None: findings on any asset
    statuses: frozenset[FindingStatus] = frozenset(
        {
            FindingStatus.OPEN,
            FindingStatus.CONFIRMED,
            FindingStatus.RETEST_REQUIRED,
            FindingStatus.ACCEPTED_RISK,
        }
    )
    methodology: str = ""
    extra: dict = field(default_factory=dict)


_METHOD_COMMON = (
    "Findings were recorded in VULNEX by the assessment team, from manual testing and "
    "from scanner results imported as files. Each finding keeps its source, and imported "
    "results that were not confirmed by a tester keep the status Open.\n\n"
    "Severity is the official CVSS rating where a CVSS score was recorded. VULNEX's "
    "contextual priority is a separate, explained figure and does not replace CVSS."
)
_METHODS = {
    "web": "The web application was tested against the OWASP Web Security Testing Guide "
    "(WSTG) and the OWASP Top 10, covering authentication, session management, access "
    "control, input handling, business logic and configuration.",
    "api": "The API was tested against the OWASP API Security Top 10 (2023), covering "
    "object- and function-level authorisation, authentication, resource consumption, "
    "mass assignment, server-side request forgery and inventory management.",
    "network": "The network was assessed following PTES and NIST SP 800-115: discovery of "
    "the agreed hosts and services, identification of exposed services and their "
    "configuration, and verification of the vulnerabilities found.",
    "mobile": "The mobile application was tested against the OWASP Mobile Application "
    "Security Testing Guide (MASTG) and the MASVS, covering storage, cryptography, "
    "authentication, network communication, platform interaction and resilience.",
    "general": "Testing followed a structured approach based on recognised standards "
    "(OWASP, PTES and NIST SP 800-115) appropriate to the assets in scope.",
}

TYPES: dict[ReportType, TypeSpec] = {
    ReportType.EXECUTIVE_SUMMARY: TypeSpec(
        ReportType.EXECUTIVE_SUMMARY,
        "Executive Summary",
        "A short report for management: key figures, risk, attack paths and priorities.",
        frozenset(
            {
                "cover",
                "confidentiality",
                "executive_summary",
                "scope",
                "statistics",
                "risk_distribution",
                "findings_summary",
                "attack_paths",
                "remediation",
                "conclusion",
            }
        ),  # fmt: skip
        methodology=_METHODS["general"],
    ),
    ReportType.TECHNICAL_VAPT: TypeSpec(
        ReportType.TECHNICAL_VAPT,
        "Technical VAPT Report",
        "The full technical report: every section and every field of each finding.",
        frozenset(_TECHNICAL),
        methodology=_METHODS["general"],
    ),
    ReportType.WEB_APPLICATION: TypeSpec(
        ReportType.WEB_APPLICATION,
        "Web Application Security Report",
        "Findings on web applications, their endpoints and domains.",
        frozenset(_TECHNICAL),
        asset_types=frozenset(
            {AssetType.WEB_APPLICATION, AssetType.ENDPOINT, AssetType.DOMAIN, AssetType.SUBDOMAIN}
        ),
        methodology=_METHODS["web"],
    ),
    ReportType.API_SECURITY: TypeSpec(
        ReportType.API_SECURITY,
        "API Security Assessment Report",
        "Findings on APIs and their endpoints.",
        frozenset(_TECHNICAL),
        asset_types=frozenset({AssetType.API, AssetType.ENDPOINT}),
        methodology=_METHODS["api"],
    ),
    ReportType.NETWORK: TypeSpec(
        ReportType.NETWORK,
        "Network Security Report",
        "Findings on hosts, IP addresses, domains and cloud resources.",
        frozenset(_TECHNICAL),
        asset_types=frozenset(
            {
                AssetType.HOST,
                AssetType.IP_ADDRESS,
                AssetType.DOMAIN,
                AssetType.SUBDOMAIN,
                AssetType.CLOUD_RESOURCE,
            }
        ),  # fmt: skip
        methodology=_METHODS["network"],
    ),
    ReportType.MOBILE: TypeSpec(
        ReportType.MOBILE,
        "Mobile Application Security Report",
        "Findings on mobile applications.",
        frozenset(_TECHNICAL),
        asset_types=frozenset({AssetType.MOBILE_APPLICATION}),
        methodology=_METHODS["mobile"],
    ),
    ReportType.RETEST: TypeSpec(
        ReportType.RETEST,
        "Retest Report",
        "Findings that were retested: their current status and latest status change.",
        frozenset(
            {
                "cover",
                "confidentiality",
                "executive_summary",
                "scope",
                "methodology",
                "limitations",
                "statistics",
                "retest_results",
                "findings",
                "evidence",
                "reproduction",
                "remediation",
                "conclusion",
            }
        ),  # fmt: skip
        statuses=frozenset(
            {FindingStatus.FIXED, FindingStatus.CLOSED, FindingStatus.RETEST_REQUIRED}
        ),
        methodology=(
            "Each finding in this report was tested again after the remediation reported by "
            "the client. The current status reflects the outcome recorded by the tester."
        ),
    ),
    ReportType.VULNERABILITY_SUMMARY: TypeSpec(
        ReportType.VULNERABILITY_SUMMARY,
        "Vulnerability Summary",
        "Figures and a one-line-per-finding list, without the detail.",
        frozenset(
            {
                "cover",
                "executive_summary",
                "statistics",
                "risk_distribution",
                "findings_summary",
                "remediation",
            }
        ),  # fmt: skip
        methodology=_METHODS["general"],
    ),
    ReportType.CUSTOM: TypeSpec(
        ReportType.CUSTOM,
        "Custom Report",
        "Start small and turn on the sections you need.",
        frozenset({"cover", "executive_summary", "findings_summary", "findings", "conclusion"}),
        methodology=_METHODS["general"],
    ),
}

CONFIDENTIALITY = (
    "This report contains confidential information about the security of {client}'s "
    "systems. It is intended only for {recipient} and must not be shared with anyone "
    "else without written permission.\n\n"
    "It describes weaknesses that could be used to harm the systems assessed. Store and "
    "send it securely, and destroy copies that are no longer needed."
)
LIMITATIONS = (
    "Testing was limited to the systems and the time window agreed with the client{window}. "
    "Systems outside that scope were not tested.\n\n"
    "The findings describe the state of the systems at the time of testing; later changes "
    "may add or remove weaknesses.\n\n"
    "Potential attack paths are shown with their validation status: only steps marked "
    "evidence-confirmed are backed by recorded evidence. None of them states that an "
    "attack was carried out."
)
AI_NOTE = (
    "Parts of this report were drafted with the help of an AI assistant from the "
    "assessment's own records, then reviewed and edited by the assessment team."
)

# Length limits for what people type into a report.
BODY_MAX = 20_000
TITLE_MAX = 200
OVERRIDE_MAX = 20_000
MAX_FINDINGS = 1_000
MAX_EVIDENCE = 300
EVIDENCE_PER_FINDING_DEFAULT = 3
IMAGES_EMBEDDED_MAX = 100
