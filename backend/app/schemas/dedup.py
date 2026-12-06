"""API contracts for correlation and deduplication (Phase 5)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.models.enums import FindingSource, FindingStatus, Severity
from app.schemas.common import MULTI_LINE
from app.schemas.vulnerability import Ref

Note = Annotated[str, StringConstraints(strip_whitespace=True, max_length=2000, pattern=MULTI_LINE)]


class FindingBrief(BaseModel):
    id: uuid.UUID
    finding_ref: str
    title: str
    severity: Severity
    status: FindingStatus
    cvss_score: float | None
    cvss_version: str | None
    category: str | None
    cwe: str | None
    asset: Ref | None
    endpoint: str | None
    http_method: str | None
    parameter: str | None
    source: FindingSource
    scanners: list[FindingSource]
    first_seen_at: datetime
    merged_duplicates: int


class ReasonOut(BaseModel):
    code: str
    label: str
    points: int


class SuggestionOut(BaseModel):
    key: str  # "<id>:<id>", ordered
    score: int
    strength: Literal["strong", "likely"]
    reasons: list[ReasonOut]
    warnings: list[str]
    keep_id: uuid.UUID  # suggested finding to keep
    keep_reason: str
    findings: list[FindingBrief]  # the two findings, suggested keep first


class SuggestionPage(BaseModel):
    items: list[SuggestionOut]
    total: int  # pairs at or above min_score
    listed: int  # how many of them can be paged through (the best ones, up to a limit)
    strong: int
    page: int
    page_size: int
    compared: int
    capped: bool  # comparison budget reached; not every pair was checked
    min_score: int
    can_triage: bool


class MergeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    duplicate_ids: list[uuid.UUID] = Field(min_length=1, max_length=50)
    note: Note | None = None


class UnmergeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    note: Note | None = None
    # Also record "not a duplicate" so the pair isn't suggested again.
    dismiss: bool = True


class DismissIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    finding_ids: list[uuid.UUID] = Field(min_length=2, max_length=2)
    note: Note | None = None


class DismissalOut(BaseModel):
    id: uuid.UUID
    assessment_id: uuid.UUID
    findings: list[FindingBrief]
    note: str | None
    dismissed_by: str | None
    created_at: datetime


class DismissalPage(BaseModel):
    items: list[DismissalOut]
    total: int
    page: int
    page_size: int
    can_triage: bool


CorrelationBy = Literal["weakness", "endpoint", "asset"]


class GroupFinding(BaseModel):
    id: uuid.UUID
    finding_ref: str
    title: str
    severity: Severity
    status: FindingStatus
    cwe: str | None
    asset: Ref | None
    endpoint: str | None
    http_method: str | None
    parameter: str | None


class CorrelationGroup(BaseModel):
    key: str
    label: str
    cwe: str | None
    asset: Ref | None
    endpoint: str | None
    finding_count: int
    asset_count: int
    endpoint_count: int
    weakness_count: int
    max_severity: Severity
    severity_counts: dict[Severity, int]
    findings: list[GroupFinding]  # most severe first, capped


class CorrelationPage(BaseModel):
    by: CorrelationBy
    items: list[CorrelationGroup]
    total: int
    page: int
    page_size: int
    findings_considered: int


class RelatedOut(BaseModel):
    possible_duplicates: list[SuggestionOut]
    same_endpoint: list[GroupFinding]
    same_endpoint_total: int
    same_weakness: list[GroupFinding]
    same_weakness_total: int
