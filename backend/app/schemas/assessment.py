from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, model_validator

from app.models.enums import AssessmentStatus, AssessmentType, Environment, MemberRole
from app.schemas.common import LongText, Name, OptionalName


def _check_dates(start: date | None, end: date | None) -> None:
    if start and end and end < start:
        raise ValueError("end_date must be on or after start_date")


class AssessmentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Name
    client_name: Name
    application_name: OptionalName | None = None
    assessment_type: AssessmentType
    environment: Environment = Environment.PRODUCTION
    scope: LongText | None = None
    start_date: date | None = None
    end_date: date | None = None
    status: AssessmentStatus = AssessmentStatus.PLANNED
    description: LongText | None = None

    @model_validator(mode="after")
    def _dates(self):
        _check_dates(self.start_date, self.end_date)
        return self


class AssessmentUpdate(BaseModel):
    """PATCH: only fields present in the body are changed (explicit null clears)."""

    model_config = ConfigDict(extra="forbid")
    name: Name | None = None
    client_name: Name | None = None
    application_name: OptionalName | None = None
    assessment_type: AssessmentType | None = None
    environment: Environment | None = None
    scope: LongText | None = None
    start_date: date | None = None
    end_date: date | None = None
    status: AssessmentStatus | None = None
    description: LongText | None = None

    @model_validator(mode="after")
    def _non_nullable(self):
        for f in ("name", "client_name", "assessment_type", "environment", "status"):
            if f in self.model_fields_set and getattr(self, f) is None:
                raise ValueError(f"{f} cannot be null")
        _check_dates(self.start_date, self.end_date)
        return self


class MyPermissions(BaseModel):
    edit: bool
    delete: bool
    manage_members: bool
    manage_assets: bool
    delete_assets: bool
    write_findings: bool
    triage_findings: bool
    delete_findings: bool
    manage_evidence: bool = False
    reveal_evidence: bool = False
    write_reports: bool = False  # Phase 10: create and edit reports


class AssessmentOut(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    name: str
    client_name: str
    application_name: str | None
    assessment_type: AssessmentType
    environment: Environment
    scope: str | None
    start_date: date | None
    end_date: date | None
    status: AssessmentStatus
    description: str | None
    created_at: datetime
    updated_at: datetime
    created_by_name: str | None
    member_count: int
    asset_count: int
    vulnerability_count: int
    my_role: MemberRole | None
    permissions: MyPermissions


class MemberOut(BaseModel):
    user_id: uuid.UUID
    full_name: str
    email: str
    user_role: str
    role: MemberRole
    is_active: bool
    added_at: datetime


class AssessmentDetail(AssessmentOut):
    members: list[MemberOut]


class MemberIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    user_id: uuid.UUID
    role: MemberRole = MemberRole.TESTER


class MemberUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: MemberRole


AssessmentSort = Literal["updated", "name", "start_date", "status"]
