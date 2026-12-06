"""Risk intelligence (Phase 8): API shapes."""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, StringConstraints

from app.models.enums import (
    AuthRequirement,
    BusinessImpact,
    DataSensitivity,
    ExploitMaturity,
    FindingStatus,
    Severity,
    ValidationStatus,
)
from app.schemas.common import MULTI_LINE

Note = Annotated[str, StringConstraints(strip_whitespace=True, max_length=500, pattern=MULTI_LINE)]
Justification = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=10, max_length=2000, pattern=MULTI_LINE),
]
AcceptanceState = Literal["active", "expiring", "expired"]


class FactorOut(BaseModel):
    key: str
    label: str
    points: float
    max_points: int
    recorded: bool
    source: str
    detail: str


class BandOut(BaseModel):
    code: str
    label: str


class OfficialCvss(BaseModel):
    """The scanner's / analyst's score, exactly as recorded. Never computed here."""

    score: float | None
    version: str | None
    vector: str | None
    severity: Severity
    severity_matches_cvss: bool


class StoredScore(BaseModel):
    score: float | None
    model_version: str | None
    calculated_at: datetime | None
    stale: bool  # the saved score differs from what the current data gives


class RiskContextIn(BaseModel):
    """Replaces the recorded context; a field left out (null) becomes "not recorded"."""

    model_config = ConfigDict(extra="forbid")
    data_sensitivity: DataSensitivity | None = None
    exploit_maturity: ExploitMaturity | None = None
    business_impact: BusinessImpact | None = None
    authentication: AuthRequirement | None = None
    note: Note | None = None


class RiskContextOut(RiskContextIn):
    updated_by: str | None = None
    updated_at: datetime | None = None


class AcceptanceOut(BaseModel):
    id: uuid.UUID
    justification: str
    accepted_by: str | None
    accepted_at: datetime
    expires_at: datetime | None
    state: AcceptanceState | None  # None once it has ended
    days_left: int | None
    ended_at: datetime | None
    ended_by: str | None
    ended_reason: str | None


class AcceptanceHistory(BaseModel):
    items: list[AcceptanceOut]  # newest first, at most 100
    total: int


class FindingRisk(BaseModel):
    finding_id: uuid.UUID
    finding_ref: str
    title: str
    status: FindingStatus
    live: bool
    score: float | None
    band: BandOut | None
    factors: list[FactorOut]
    recorded: int
    total: int
    note: str | None
    model_version: str
    official: OfficialCvss
    stored: StoredScore
    context: RiskContextOut
    acceptance: AcceptanceOut | None
    can_edit: bool


class RiskRow(BaseModel):
    finding_id: uuid.UUID
    finding_ref: str
    title: str
    status: FindingStatus
    severity: Severity
    asset: str | None
    official_cvss: float | None
    cvss_version: str | None
    score: float | None
    band: BandOut | None
    recorded: int
    stored_score: float | None
    acceptance_state: AcceptanceState | None


class BucketOut(BaseModel):
    label: str
    count: int


class RiskSummary(BaseModel):
    model_version: str
    findings: int  # kept findings (merged duplicates excluded)
    scored: int
    not_live: int
    by_band: dict[str, int]
    distribution: list[BucketOut]
    unrecorded: dict[str, int]  # factor key → live findings with no input for it
    stale: int
    last_calculated_at: datetime | None
    acceptances: dict[str, int]  # active, expiring, expired
    paths: dict[str, int]  # by band, plus "total"
    paths_capped: bool
    can_recalculate: bool


class RiskPage(BaseModel):
    items: list[RiskRow]
    total: int
    page: int
    page_size: int


class PathFinding(BaseModel):
    finding_id: uuid.UUID
    finding_ref: str
    title: str
    score: float | None


class PathRisk(BaseModel):
    relationship_ids: list[uuid.UUID]
    labels: list[str]
    status: ValidationStatus
    hops: int
    score: float | None
    band: BandOut | None
    weight: float
    findings: list[PathFinding]


class PathRiskPage(BaseModel):
    items: list[PathRisk]
    total: int  # potential paths found (capped)
    capped: bool
    listed: int


class RecalcOut(BaseModel):
    model_version: str
    scored: int
    not_live: int
    changed: int
    calculated_at: datetime


class AcceptanceRow(BaseModel):
    acceptance_id: uuid.UUID
    finding_id: uuid.UUID
    finding_ref: str
    title: str
    severity: Severity
    justification: str
    accepted_by: str | None
    accepted_at: datetime
    expires_at: datetime | None
    state: AcceptanceState
    days_left: int | None


class AcceptancePage(BaseModel):
    items: list[AcceptanceRow]
    total: int
    page: int
    page_size: int
    counts: dict[str, int]


class RenewIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    justification: Justification
    expires_on: date | None = None
