"""API contracts for Phase 11: team management, comments, ownership and
remediation, notifications, the audit-log viewer and integrations."""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.models.enums import (
    AssessmentStatus,
    FindingStatus,
    ImporterKind,
    IntegrationMode,
    MemberRole,
    NotificationKind,
    Severity,
    UserRole,
)
from app.schemas.common import MULTI_LINE, Page

CommentBody = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=5000, pattern=MULTI_LINE)
]


# ------------------------------------------------------------------- team
class TeamUserOut(BaseModel):
    id: uuid.UUID
    email: str
    full_name: str
    role: UserRole
    is_active: bool
    last_login_at: datetime | None
    created_at: datetime
    must_change_password: bool
    # A temporary password left unused past TEMPORARY_PASSWORD_DAYS: reset it.
    temporary_password_expired: bool = False
    mfa_enabled: bool = False  # two-step sign-in (Phase 12)
    locked: bool  # temporarily locked after failed sign-ins
    assessments: int  # assessment memberships
    open_findings: int  # live findings they own that are still open


class TeamPage(Page[TeamUserOut]):
    pass


class MembershipOut(BaseModel):
    assessment_id: uuid.UUID
    assessment_name: str
    client_name: str | None
    status: AssessmentStatus
    role: MemberRole
    can_manage: bool  # the caller may change or remove this membership


class TeamUserPermissions(BaseModel):
    edit: bool  # name and role
    deactivate: bool
    reset_password: bool
    sign_out: bool
    assign: bool  # add to assessments
    reset_mfa: bool = False  # turn off two-step sign-in (a lost phone)


class TeamUserDetail(TeamUserOut):
    password_changed_at: datetime | None
    active_sessions: int
    memberships: list[MembershipOut]
    overdue_findings: int
    permissions: TeamUserPermissions


class TemporaryPasswordOut(BaseModel):
    """Shown once; the user must replace it at their next sign-in."""

    temporary_password: str
    sessions_revoked: int = 0


class UserCreatedOut(TeamUserOut):
    temporary_password: str | None = None


class SignedOutOut(BaseModel):
    sessions_revoked: int


# -------------------------------------------------------------- comments
class CommentAuthor(BaseModel):
    id: uuid.UUID
    name: str


class FindingCommentOut(BaseModel):
    id: uuid.UUID
    author: CommentAuthor | None
    body: str
    masked: bool  # credentials in the text are masked for this reader
    created_at: datetime
    edited_at: datetime | None
    can_edit: bool
    can_delete: bool


class CommentPage(Page[FindingCommentOut]):
    can_comment: bool


class FindingCommentIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    body: CommentBody
    # People to notify ("mention"); each must be able to see the assessment.
    notify: list[uuid.UUID] = Field(default_factory=list, max_length=10)


class FindingCommentEdit(BaseModel):
    model_config = ConfigDict(extra="forbid")
    body: CommentBody


class MentionCandidate(BaseModel):
    id: uuid.UUID
    name: str
    role: str  # assessment role or workspace role for org-wide users


# ---------------------------------------------------- ownership and remediation
class BulkAssignIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    finding_ids: list[uuid.UUID] = Field(min_length=1, max_length=200)
    owner_id: uuid.UUID | None  # null = unassign


class BulkAssignOut(BaseModel):
    updated: int
    unchanged: int


class OwnerLoad(BaseModel):
    owner_id: uuid.UUID | None  # None = unassigned
    name: str
    open: int
    overdue: int


class RemediationItem(BaseModel):
    id: uuid.UUID
    finding_ref: str
    title: str
    severity: Severity
    status: FindingStatus
    owner: str | None
    due: date
    days_overdue: int


class RemediationSummary(BaseModel):
    """Live findings of one assessment (merged duplicates and false positives left out)."""

    by_status: dict[FindingStatus, int]
    open: int  # open, confirmed or retest required
    overdue: int
    due_soon: int  # due within the next 14 days
    without_due_date: int  # open without a due date
    unassigned: int  # open without an owner
    owners: list[OwnerLoad]
    overdue_items: list[RemediationItem]
    today: date


# --------------------------------------------------------- notifications
class NotificationOut(BaseModel):
    id: uuid.UUID
    kind: NotificationKind
    title: str
    entity_type: str
    entity_id: uuid.UUID | None
    assessment_id: uuid.UUID | None
    assessment_name: str | None
    actor: str | None
    created_at: datetime
    read: bool


class NotificationPage(Page[NotificationOut]):
    unread: int


class MarkReadIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ids: list[uuid.UUID] | None = Field(default=None, max_length=100)  # None = all
    all: bool = False


class MarkReadOut(BaseModel):
    marked: int
    unread: int


# ------------------------------------------------------------- audit log
class AuditActor(BaseModel):
    id: uuid.UUID
    name: str
    email: str


class AuditEntryOut(BaseModel):
    id: uuid.UUID
    created_at: datetime
    actor: AuditActor | None
    action: str
    entity_type: str
    entity_id: uuid.UUID | None
    assessment_id: uuid.UUID | None
    assessment_name: str | None  # None when deleted or not linked
    summary: str
    details: dict[str, Any]
    ip_address: str | None


class AuditPage(Page[AuditEntryOut]):
    pass


class FacetCount(BaseModel):
    value: str
    count: int


class AuditFacets(BaseModel):
    actions: list[FacetCount]
    entity_types: list[FacetCount]


# ---------------------------------------------------------- integrations
class IntegrationFormat(BaseModel):
    importer: ImporterKind
    label: str
    extensions: list[str]
    steps: list[str]
    notes: list[str]


class IntegrationStats(BaseModel):
    imports: int  # succeeded or partly succeeded
    failed: int
    last_import_at: datetime | None
    findings_created: int


class IntegrationOut(BaseModel):
    key: str
    name: str
    vendor: str
    summary: str
    mode: IntegrationMode
    live: Literal[False] = False  # no live connection exists for any integration today
    enabled: bool
    formats: list[IntegrationFormat]
    stats: IntegrationStats


class IntegrationList(BaseModel):
    items: list[IntegrationOut]
    can_manage: bool
    workspace_id: uuid.UUID


class IntegrationUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool


# ----------------------------------------------------- workspace security
class WorkspaceSecurityOut(BaseModel):
    require_mfa: bool
    people_without_mfa: int  # active people who haven't set it up
    mfa_available: bool  # the server has an encryption key
    can_manage: bool


class WorkspaceSecurityIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    require_mfa: bool
