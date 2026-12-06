"""ReportForge API contracts (Phase 10)."""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.models.enums import (
    AIAnalysisType,
    EvidenceType,
    FindingStatus,
    ReportFormat,
    ReportStatus,
    ReportType,
    Severity,
)
from app.schemas.common import MULTI_LINE, SINGLE_LINE
from app.services.reportforge.catalog import BODY_MAX, MAX_FINDINGS, OVERRIDE_MAX, TITLE_MAX

SectionKey = Literal[
    "cover", "confidentiality", "executive_summary", "scope", "methodology", "limitations",
    "assets", "statistics", "risk_distribution", "findings_summary", "findings", "evidence",
    "reproduction", "business_impact", "remediation", "attack_paths", "retest_results",
    "conclusion",
]  # fmt: skip
FindingField = Literal["description", "reproduction_steps", "business_impact", "remediation"]
Line = Annotated[str, StringConstraints(strip_whitespace=True, max_length=200, pattern=SINGLE_LINE)]
ShortLine = Annotated[
    str, StringConstraints(strip_whitespace=True, max_length=60, pattern=SINGLE_LINE)
]
ReportTitle = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300, pattern=SINGLE_LINE)
]
SectionTitle = Annotated[
    str, StringConstraints(strip_whitespace=True, max_length=TITLE_MAX, pattern=SINGLE_LINE)
]
Body = Annotated[str, StringConstraints(max_length=BODY_MAX, pattern=MULTI_LINE)]
OverrideText = Annotated[str, StringConstraints(max_length=OVERRIDE_MAX, pattern=MULTI_LINE)]
Note = Annotated[str, StringConstraints(strip_whitespace=True, max_length=500, pattern=MULTI_LINE)]
Version = Annotated[int, Field(ge=1, le=10_000_000)]


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ReportSettings(_In):
    client_name: Line = ""
    prepared_by: Line | None = None
    prepared_for: Line | None = None
    classification: ShortLine = "Confidential"
    report_date: date
    document_version: Annotated[
        str,
        StringConstraints(strip_whitespace=True, min_length=1, max_length=20, pattern=SINGLE_LINE),
    ] = "1.0"
    include_images: bool = True
    evidence_chars: int = Field(default=3000, ge=500, le=20_000)
    assets_scope: Literal["findings", "all"] = "findings"


class SectionIn(_In):
    key: SectionKey
    enabled: bool
    title: SectionTitle | None = None
    body: Body | None = None
    ai_reviewed: bool | None = None  # confirm (or withdraw) review of an AI draft


class ReportCreate(_In):
    assessment_id: uuid.UUID
    report_type: ReportType
    title: ReportTitle | None = None
    select_findings: bool = True  # pick findings by the type's rules (else start empty)


class ReportPatch(_In):
    base_version: Version
    title: ReportTitle | None = None
    settings: ReportSettings | None = None
    sections: list[SectionIn] | None = Field(default=None, max_length=40)


class StatusIn(_In):
    base_version: Version
    status: ReportStatus
    note: Note | None = None


class FindingsChange(_In):
    base_version: Version
    add: list[uuid.UUID] = Field(default_factory=list, max_length=MAX_FINDINGS)
    remove: list[uuid.UUID] = Field(default_factory=list, max_length=MAX_FINDINGS)
    order: list[uuid.UUID] | None = Field(default=None, max_length=MAX_FINDINGS)


class OverrideIn(_In):
    base_version: Version
    text: OverrideText | None = None  # None or empty: use the finding's own text
    reviewed: bool | None = None


class EvidenceChange(_In):
    base_version: Version
    add: list[uuid.UUID] = Field(default_factory=list, max_length=50)
    remove: list[uuid.UUID] = Field(default_factory=list, max_length=50)


class AIDraftIn(_In):
    base_version: Version
    analysis_id: uuid.UUID
    section: SectionKey | None = None
    finding_id: uuid.UUID | None = None
    field: FindingField | None = None


class ArtifactIn(_In):
    format: ReportFormat


# ------------------------------------------------------------------- output
class SectionOut(BaseModel):
    key: SectionKey
    title: str  # what the report shows
    default_title: str
    kind: str
    help: str
    enabled: bool
    body: str | None
    default_body: str | None  # the template text, for "reset to default"
    source: Literal["template", "analyst", "ai"] | None
    ai_analysis_id: uuid.UUID | None = None
    ai_reviewed: bool | None = None
    ai_types: list[AIAnalysisType]


class OverrideOut(BaseModel):
    text: str
    source: Literal["analyst", "ai"]
    ai_analysis_id: uuid.UUID | None = None
    reviewed: bool


class ReportEvidenceOut(BaseModel):
    id: uuid.UUID
    title: str
    evidence_type: EvidenceType
    kind: str
    restricted: bool
    selected: bool
    via_finding_ref: str | None = None


class ReportFindingOut(BaseModel):
    id: uuid.UUID  # the finding
    finding_ref: str
    title: str
    severity: Severity
    status: FindingStatus
    cvss_score: float | None
    asset_name: str | None
    position: int
    excluded: str | None = None  # why it won't be exported (merged, false positive)
    overrides: dict[str, OverrideOut]
    evidence: list[ReportEvidenceOut]
    evidence_total: int  # evidence available for the finding (and its merged duplicates)


class ReportPermissions(BaseModel):
    edit: bool
    finalize: bool
    reopen: bool
    delete: bool
    export: bool  # preview and download
    issue: bool  # keep files as records (never in the demo workspace)
    restricted: bool  # may choose restricted evidence and open reports that hold it


class ReportSummary(BaseModel):
    id: uuid.UUID
    assessment_id: uuid.UUID
    assessment_name: str
    report_type: ReportType
    type_label: str
    title: str
    status: ReportStatus
    version: int
    findings_count: int
    artifacts_count: int
    created_at: datetime
    created_by: str | None
    updated_at: datetime
    updated_by: str | None
    finalized_at: datetime | None
    finalized_by: str | None


class ReportDetail(ReportSummary):
    settings: ReportSettings
    sections: list[SectionOut]
    findings: list[ReportFindingOut]
    permissions: ReportPermissions
    warnings: list[str]
    blockers: list[str]  # why it can't be final yet
    unreviewed_ai: int
    contains_restricted: bool
    assessment_findings: int  # live findings in the assessment (for "N not in this report")
    # A final report whose findings or evidence changed after approval.
    changed_since_final: bool = False


class FindingOption(BaseModel):
    id: uuid.UUID
    finding_ref: str
    title: str
    severity: Severity
    status: FindingStatus
    asset_name: str | None
    in_report: bool
    blocked: str | None = None  # why it can't be added


class AIOption(BaseModel):
    id: uuid.UUID
    analysis_type: AIAnalysisType
    created_at: datetime
    created_by: str | None
    summary: str
    finding_refs: list[str]


class ArtifactOut(BaseModel):
    id: uuid.UUID
    report_id: uuid.UUID
    format: ReportFormat
    filename: str
    size_bytes: int
    sha256: str
    report_version: int
    report_status: ReportStatus
    findings_count: int
    contains_restricted: bool
    generated_at: datetime
    generated_by: str | None
    can_download: bool
    can_delete: bool


class TypeOut(BaseModel):
    key: ReportType
    label: str
    description: str
    sections: list[str]
    selects: str  # which findings it picks by default, in words


class SectionSpecOut(BaseModel):
    key: str
    title: str
    kind: str
    help: str
    ai_types: list[AIAnalysisType]


class CatalogOut(BaseModel):
    types: list[TypeOut]
    sections: list[SectionSpecOut]
    finding_fields: dict[str, str]
    formats: list[ReportFormat]
    limits: dict[str, int]


# ------------------------------------------------------------------ preview
class PreviewBlock(BaseModel):
    kind: Literal["p", "li"]
    text: str


class PreviewEvidence(BaseModel):
    id: uuid.UUID
    title: str
    type_label: str
    kind: Literal["text", "image", "pdf"]
    restricted: bool
    via_ref: str | None = None
    text: str | None = None
    truncated: bool = False
    chars: int = 0
    note: str | None = None
    filename: str | None = None
    captured_at: str | None = None


class PreviewFinding(BaseModel):
    id: uuid.UUID
    ref: str
    title: str
    severity: str
    severity_key: Severity
    status: str
    status_key: FindingStatus
    cvss_version: str | None
    cvss_score: float | None
    cvss_vector: str | None
    severity_override: bool
    cwe: str | None
    owasp: str | None
    category: str | None
    asset: str | None
    endpoint: str | None
    method: str | None
    parameter: str | None
    description: list[PreviewBlock]
    reproduction: list[PreviewBlock]
    impact: list[PreviewBlock]
    remediation: list[PreviewBlock]
    references: list[str]
    sources: list[str]
    priority: str | None
    first_seen: str
    last_seen: str
    merged: list[str]
    owner: str | None
    evidence: list[PreviewEvidence]
    ai_fields: list[str]


class PreviewSection(BaseModel):
    key: SectionKey
    title: str
    kind: str
    blocks: list[PreviewBlock]
    ai: bool


class ReportPreview(BaseModel):
    """The report exactly as the files will show it (images are only in the files)."""

    meta: dict
    sections: list[PreviewSection]
    parts: list[str]
    findings: list[PreviewFinding]
    excluded: list[str]
    stats: dict
    risk: dict
    assets: list[dict]
    paths: dict
    remediation: list[dict]
    retest: list[dict]
    key_figures: str
    conclusion_figures: str
    ai_note: str | None
    contains_restricted: bool
    warnings: list[str]
