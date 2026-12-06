"""Domain enumerations. Stored as VARCHAR + CHECK constraint (see `_base.enum_col`)."""

from enum import StrEnum


def human(value: StrEnum) -> str:
    """'retest_required' -> 'retest required' for messages and audit summaries."""
    return value.value.replace("_", " ")


# --- Identity -------------------------------------------------------------
class UserRole(StrEnum):
    ADMINISTRATOR = "administrator"
    SECURITY_MANAGER = "security_manager"
    SECURITY_ANALYST = "security_analyst"
    VIEWER = "viewer"


class MemberRole(StrEnum):
    LEAD = "lead"
    TESTER = "tester"
    REVIEWER = "reviewer"
    OBSERVER = "observer"


# --- Assessments ----------------------------------------------------------
class AssessmentType(StrEnum):
    WEB_APPLICATION = "web_application"
    API = "api"
    NETWORK = "network"
    MOBILE = "mobile"
    CLOUD = "cloud"
    INTERNAL = "internal"
    EXTERNAL = "external"
    CUSTOM = "custom"


class AssessmentStatus(StrEnum):
    PLANNED = "planned"
    IN_PROGRESS = "in_progress"
    REPORTING = "reporting"
    COMPLETED = "completed"
    ARCHIVED = "archived"


class Environment(StrEnum):
    PRODUCTION = "production"
    STAGING = "staging"
    UAT = "uat"
    DEVELOPMENT = "development"
    OTHER = "other"


# --- Assets ---------------------------------------------------------------
class AssetType(StrEnum):
    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    IP_ADDRESS = "ip_address"
    HOST = "host"
    WEB_APPLICATION = "web_application"
    API = "api"
    ENDPOINT = "endpoint"
    MOBILE_APPLICATION = "mobile_application"
    CLOUD_RESOURCE = "cloud_resource"


class Criticality(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Exposure(StrEnum):
    INTERNET = "internet"
    PARTNER = "partner"
    INTERNAL = "internal"
    UNKNOWN = "unknown"


class AssetRelationshipType(StrEnum):
    HOSTS = "hosts"
    EXPOSES = "exposes"
    RESOLVES_TO = "resolves_to"
    DEPENDS_ON = "depends_on"
    TRUSTS = "trusts"


# --- Vulnerabilities ------------------------------------------------------
class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)


class FindingStatus(StrEnum):
    OPEN = "open"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"
    FIXED = "fixed"
    RETEST_REQUIRED = "retest_required"
    CLOSED = "closed"


# Statuses that still represent live exposure.
ACTIVE_FINDING_STATUSES: tuple[FindingStatus, ...] = (
    FindingStatus.OPEN,
    FindingStatus.CONFIRMED,
    FindingStatus.RETEST_REQUIRED,
)


# Finding status workflow. Reopening is always possible; "closed" is terminal
# except for reopening. Notes are mandatory where a judgement must be recorded.
STATUS_TRANSITIONS: dict[FindingStatus, tuple[FindingStatus, ...]] = {
    FindingStatus.OPEN: (
        FindingStatus.CONFIRMED,
        FindingStatus.FALSE_POSITIVE,
        FindingStatus.ACCEPTED_RISK,
        FindingStatus.FIXED,
        FindingStatus.CLOSED,
    ),
    FindingStatus.CONFIRMED: (
        FindingStatus.FALSE_POSITIVE,
        FindingStatus.ACCEPTED_RISK,
        FindingStatus.FIXED,
        FindingStatus.CLOSED,
        FindingStatus.OPEN,
    ),
    FindingStatus.FIXED: (
        FindingStatus.RETEST_REQUIRED,
        FindingStatus.CLOSED,
        FindingStatus.OPEN,
    ),
    FindingStatus.RETEST_REQUIRED: (
        FindingStatus.FIXED,
        FindingStatus.CONFIRMED,
        FindingStatus.OPEN,
        FindingStatus.CLOSED,
    ),
    FindingStatus.FALSE_POSITIVE: (FindingStatus.OPEN,),
    FindingStatus.ACCEPTED_RISK: (
        FindingStatus.OPEN,
        FindingStatus.CONFIRMED,
        FindingStatus.FIXED,
        FindingStatus.CLOSED,
    ),
    FindingStatus.CLOSED: (FindingStatus.OPEN,),
}
NOTE_REQUIRED_STATUSES: tuple[FindingStatus, ...] = (
    FindingStatus.FALSE_POSITIVE,
    FindingStatus.ACCEPTED_RISK,
)


class FindingSource(StrEnum):
    MANUAL = "manual"
    BURP = "burp"
    NMAP = "nmap"
    NUCLEI = "nuclei"
    OPENAPI = "openapi"
    CSV = "csv"
    DEMO = "demo"


class ImporterKind(StrEnum):
    BURP_XML = "burp_xml"
    BURP_JSON = "burp_json"
    NMAP_XML = "nmap_xml"
    NUCLEI_JSON = "nuclei_json"
    OPENAPI = "openapi"
    CSV = "csv"


class ImportStatus(StrEnum):
    PENDING = "pending"
    SUCCEEDED = "succeeded"
    PARTIAL = "partial"
    FAILED = "failed"


# --- Evidence -------------------------------------------------------------
class EvidenceType(StrEnum):
    HTTP_REQUEST = "http_request"
    HTTP_RESPONSE = "http_response"
    SCREENSHOT = "screenshot"
    NOTE = "note"
    LOG = "log"
    SCANNER_OUTPUT = "scanner_output"
    REPRODUCTION_STEPS = "reproduction_steps"
    DOCUMENT = "document"


# --- Attack graph ---------------------------------------------------------
class GraphNodeType(StrEnum):
    ENTRY_POINT = "entry_point"
    ASSET = "asset"
    HOST = "host"
    DOMAIN = "domain"
    API = "api"
    ENDPOINT = "endpoint"
    USER_ROLE = "user_role"
    VULNERABILITY = "vulnerability"
    SENSITIVE_RESOURCE = "sensitive_resource"
    AUTH_BOUNDARY = "auth_boundary"
    TRUST_BOUNDARY = "trust_boundary"
    IMPACT = "impact"


class GraphRelationshipType(StrEnum):
    REACHES = "reaches"
    AUTHENTICATES_AS = "authenticates_as"
    EXPLOITS = "exploits"
    ESCALATES_TO = "escalates_to"
    EXPOSES = "exposes"
    GRANTS_ACCESS_TO = "grants_access_to"
    TRUSTS = "trusts"
    CROSSES_BOUNDARY = "crosses_boundary"
    LEADS_TO = "leads_to"


class ValidationStatus(StrEnum):
    """Strength of the claim that a relationship holds.

    Ordered strongest -> weakest. A path is only as strong as its weakest hop.
    """

    EVIDENCE_CONFIRMED = "evidence_confirmed"
    ANALYST_VALIDATED = "analyst_validated"
    AI_SUGGESTED = "ai_suggested"
    UNVERIFIED = "unverified"


VALIDATION_STRENGTH: dict[ValidationStatus, int] = {
    ValidationStatus.EVIDENCE_CONFIRMED: 3,
    ValidationStatus.ANALYST_VALIDATED: 2,
    ValidationStatus.AI_SUGGESTED: 1,
    ValidationStatus.UNVERIFIED: 0,
}


class RelationshipOrigin(StrEnum):
    IMPORTER = "importer"
    ANALYST = "analyst"
    AI = "ai"
    # Derived by VULNEX's own rules from recorded assets and findings (Phase 6).
    # Always stored as unverified: a rule is not a test.
    RULE = "rule"


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


# --- AI / Reports / Integrations -----------------------------------------
class AIAnalysisType(StrEnum):
    EXPLANATION = "explanation"
    TECHNICAL_IMPACT = "technical_impact"
    BUSINESS_IMPACT = "business_impact"
    CORRELATION = "correlation"
    ATTACK_PATH = "attack_path"
    REMEDIATION = "remediation"
    VALIDATION_TESTS = "validation_tests"
    PRIORITIZATION = "prioritization"
    EXECUTIVE_SUMMARY = "executive_summary"
    RETEST = "retest"


class AIAnalysisStatus(StrEnum):
    RUNNING = "running"  # the provider call is in progress; its tokens are reserved (0008)
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    REJECTED = "rejected"  # output failed validation (e.g. cited unknown IDs)


class ReportType(StrEnum):
    EXECUTIVE_SUMMARY = "executive_summary"
    TECHNICAL_VAPT = "technical_vapt"
    WEB_APPLICATION = "web_application"
    API_SECURITY = "api_security"
    NETWORK = "network"
    MOBILE = "mobile"
    RETEST = "retest"
    VULNERABILITY_SUMMARY = "vulnerability_summary"
    CUSTOM = "custom"


class ReportStatus(StrEnum):
    DRAFT = "draft"
    IN_REVIEW = "in_review"
    FINAL = "final"


class ReportFormat(StrEnum):
    PDF = "pdf"
    DOCX = "docx"
    XLSX = "xlsx"


class IntegrationMode(StrEnum):
    FILE_IMPORT = "file_import"
    API = "api"


# --- Collaboration (Phase 11) ----------------------------------------------
class NotificationKind(StrEnum):
    FINDING_ASSIGNED = "finding_assigned"  # you became a finding's owner
    COMMENT = "comment"  # a comment on a finding you own
    MENTION = "mention"  # someone asked for your attention in a comment
    ASSESSMENT_ASSIGNED = "assessment_assigned"  # added to an assessment's team
    REPORT_REVIEW = "report_review"  # a report was sent for review
    REPORT_APPROVED = "report_approved"  # a report you wrote was approved as final


# --- Risk intelligence (Phase 8) ------------------------------------------
class DataSensitivity(StrEnum):
    """What the finding could expose: recorded by an analyst, never guessed."""

    NONE = "none"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    REGULATED = "regulated"


class ExploitMaturity(StrEnum):
    """How far public exploitation is known to have gone. VULNEX has no threat
    feed, so this is what the analyst knows and records."""

    NONE = "none"
    PROOF_OF_CONCEPT = "proof_of_concept"
    FUNCTIONAL = "functional"
    WEAPONISED = "weaponised"


class BusinessImpact(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AuthRequirement(StrEnum):
    NONE = "none"
    USER = "user"
    ADMIN = "admin"
