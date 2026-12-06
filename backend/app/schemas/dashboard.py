"""Dashboard and workspace API contracts."""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict

from app.models.enums import AssessmentStatus, FindingStatus, Severity, ValidationStatus

Bucket = Literal["day", "week", "month"]


class WorkspaceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    slug: str
    is_demo: bool
    assessment_count: int


class AssessmentOption(BaseModel):
    id: uuid.UUID
    name: str
    client_name: str
    application_name: str | None
    status: AssessmentStatus


class SeverityCounts(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0


class Totals(BaseModel):
    assessments: int
    assets: int
    vulnerabilities: int
    active_vulnerabilities: int
    severity: SeverityCounts


class CvssBin(BaseModel):
    label: str  # "0–1", …, "9–10"
    lower: float
    upper: float
    count: int


class CvssDistribution(BaseModel):
    """Official CVSS as imported (never recalculated)."""

    kind: Literal["official_cvss"] = "official_cvss"
    bins: list[CvssBin]
    without_score: int


class ContextualRiskOut(BaseModel):
    """VULNEX's own contextual scores as last saved per assessment (Phase 8),
    shown apart from the official CVSS. Business priority bands P1–P4."""

    kind: Literal["contextual_risk"] = "contextual_risk"
    model_version: str
    by_band: dict[str, int]
    not_calculated: int  # live findings with no saved score yet
    stale_model: int  # saved by an older model version
    last_calculated_at: datetime | None


class TrendPoint(BaseModel):
    period_start: date
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0
    total: int = 0


class AssetRisk(BaseModel):
    asset_id: uuid.UUID
    name: str
    asset_type: str
    assessment_name: str
    severity: SeverityCounts
    total: int
    weighted_score: int


class ApplicationRisk(BaseModel):
    application_name: str
    assessments: int
    total: int
    critical: int
    high: int


class CategoryCount(BaseModel):
    category: str
    count: int


class StatusCount(BaseModel):
    status: FindingStatus
    count: int


class ActivityItem(BaseModel):
    id: uuid.UUID
    created_at: datetime
    action: str
    summary: str
    actor_name: str | None
    assessment_id: uuid.UUID | None
    assessment_name: str | None


class AttackPathExampleOut(BaseModel):
    assessment_id: uuid.UUID
    assessment_name: str
    node_labels: list[str]
    validation_status: ValidationStatus
    hops: int


class AttackPathsOut(BaseModel):
    total: int
    capped: bool
    by_status: dict[ValidationStatus, int]
    entry_points: int
    sensitive_resources: int
    examples: list[AttackPathExampleOut]


class AppliedFilters(BaseModel):
    assessment_id: uuid.UUID | None
    severity: list[Severity]
    status: list[FindingStatus]
    q: str | None
    date_from: date | None
    date_to: date | None
    bucket: Bucket


class DashboardOut(BaseModel):
    workspace: WorkspaceOut
    filters: AppliedFilters
    generated_at: datetime
    totals: Totals
    cvss_distribution: CvssDistribution
    contextual_risk: ContextualRiskOut
    trend: list[TrendPoint]
    most_vulnerable_assets: list[AssetRisk]
    top_applications: list[ApplicationRisk]
    top_categories: list[CategoryCount]
    status_breakdown: list[StatusCount]
    recent_activity: list[ActivityItem]
    attack_paths: AttackPathsOut
