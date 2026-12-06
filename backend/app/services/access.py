"""Authorization: who can see and change what.

Rules (docs/ARCHITECTURE.md §3, "Access model"):

* A user belongs to one organization (workspace). Demo workspaces are
  readable by every signed-in user and writable by nobody.
* Administrators and Security Managers see every assessment in their
  workspace; Security Analysts and Viewers see only assessments they are
  members of.
* Anything a user cannot read is reported as **not found** (404), so IDs
  belonging to other tenants cannot be probed. Something a user can read but
  not change is **forbidden** (403).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import ConflictError, ForbiddenError, NotFoundError
from app.models import Assessment, AssessmentMember, Asset, Organization, User, UserSession
from app.models.enums import AssessmentStatus, MemberRole, UserRole

ORG_WIDE_ROLES = (UserRole.ADMINISTRATOR, UserRole.SECURITY_MANAGER)


@dataclass
class Principal:
    user: User
    session: UserSession
    ip: str | None = None

    @property
    def org_id(self) -> uuid.UUID:
        return self.user.organization_id

    @property
    def role(self) -> UserRole:
        return self.user.role

    @property
    def org_wide(self) -> bool:
        return self.role in ORG_WIDE_ROLES

    @property
    def is_admin(self) -> bool:
        return self.role == UserRole.ADMINISTRATOR


# ------------------------------------------------------------------ workspaces
def can_read_org(p: Principal, org: Organization) -> bool:
    return org.id == p.org_id or org.is_demo


def can_write_org(p: Principal, org: Organization) -> bool:
    return org.id == p.org_id and not org.is_demo and p.role != UserRole.VIEWER


def get_readable_org(db: Session, p: Principal, org_id: uuid.UUID) -> Organization:
    org = db.get(Organization, org_id)
    if org is None or not can_read_org(p, org):
        raise NotFoundError("Workspace not found.")
    return org


def visible_assessment_ids(db: Session, p: Principal, org: Organization) -> set[uuid.UUID] | None:
    """None = every assessment in the workspace is visible."""
    if org.is_demo or (org.id == p.org_id and p.org_wide):
        return None
    return set(
        db.scalars(
            select(AssessmentMember.assessment_id)
            .join(Assessment, Assessment.id == AssessmentMember.assessment_id)
            .where(AssessmentMember.user_id == p.user.id, Assessment.organization_id == org.id)
        )
    )


# ----------------------------------------------------------------- assessments
@dataclass(frozen=True)
class Capabilities:
    """What a principal may do inside one assessment.

    Content (assets, findings) is read-only while the assessment is archived;
    `archived` lets callers answer 409 instead of a misleading 403.
    """

    edit: bool  # assessment metadata
    delete: bool  # the assessment itself
    manage_members: bool
    manage_assets: bool  # create/edit assets and relationships
    delete_assets: bool
    write_findings: bool  # create/edit findings
    triage_findings: bool  # change finding status
    delete_findings: bool
    edit_graph: bool  # attack-graph nodes and relationships, graph builder
    validate_graph: bool  # validation status of relationships, evidence links
    run_ai: bool  # start AI analyses (they cost money and are stored)
    manage_evidence: bool  # upload, edit and attach evidence (Phase 9)
    delete_evidence: bool
    comment: bool  # analyst comments on evidence
    # See evidence unmasked, and restricted evidence at all (a read: allowed on
    # archived assessments too; audited). Observers never can.
    reveal_evidence: bool
    # ReportForge (Phase 10): write = create and edit reports; finalize = approve a
    # report as final (reviewers too); reopen and delete = leads and org-wide roles;
    # export = preview and download (anyone who writes or reviews; a read, so
    # archived assessments allow it, like revealing evidence; in the demo
    # workspace everyone, as it holds only sample data); issue = keep files as
    # records (exporters, never in the read-only demo).
    write_reports: bool
    finalize_reports: bool
    reopen_reports: bool
    delete_reports: bool
    export_reports: bool
    issue_reports: bool
    archived: bool


def capabilities(
    *,
    writable: bool,
    org_wide: bool,
    role: MemberRole | None,
    status: AssessmentStatus,
    demo: bool = False,
) -> Capabilities:
    lead = role == MemberRole.LEAD
    tester = role == MemberRole.TESTER
    reviewer = role == MemberRole.REVIEWER
    archived = status == AssessmentStatus.ARCHIVED
    content = writable and not archived
    edit = writable and (org_wide or lead)
    return Capabilities(
        edit=edit,
        delete=writable and org_wide,
        manage_members=edit,
        manage_assets=content and (org_wide or lead or tester),
        delete_assets=content and (org_wide or lead),
        write_findings=content and (org_wide or lead or tester),
        triage_findings=content and (org_wide or lead or tester or reviewer),
        delete_findings=content and (org_wide or lead),
        edit_graph=content and (org_wide or lead or tester),
        validate_graph=content and (org_wide or lead or tester or reviewer),
        run_ai=content and (org_wide or lead or tester or reviewer),
        manage_evidence=content and (org_wide or lead or tester),
        delete_evidence=content and (org_wide or lead),
        comment=content and (org_wide or lead or tester or reviewer),
        # A read, so archived assessments allow it; only in the user's own workspace.
        reveal_evidence=writable and (org_wide or lead or tester or reviewer),
        write_reports=content and (org_wide or lead or tester),
        finalize_reports=content and (org_wide or lead or reviewer),
        reopen_reports=content and (org_wide or lead),
        delete_reports=content and (org_wide or lead),
        export_reports=demo or (writable and (org_wide or lead or tester or reviewer)),
        issue_reports=writable and (org_wide or lead or tester or reviewer),
        archived=archived,
    )


@dataclass
class AssessmentAccess:
    assessment: Assessment
    org: Organization
    membership: AssessmentMember | None
    writable: bool
    org_wide: bool
    caps: Capabilities

    @property
    def can_edit(self) -> bool:
        return self.caps.edit

    @property
    def can_delete(self) -> bool:
        return self.caps.delete

    @property
    def can_manage_members(self) -> bool:
        return self.caps.manage_members

    def require(self, capability: str, message: str) -> None:
        """409 if only the archived state blocks it; otherwise 403."""
        if getattr(self.caps, capability):
            return
        if self.caps.archived:
            unarchived = capabilities(
                writable=self.writable,
                org_wide=self.org_wide,
                role=self.membership.role if self.membership else None,
                status=AssessmentStatus.IN_PROGRESS,
                demo=self.org.is_demo,
            )
            if getattr(unarchived, capability):
                raise ConflictError(
                    "This assessment is archived and read-only. Change its status to make changes."
                )
        raise ForbiddenError(message)


def infer_workspace(
    db: Session,
    p: Principal,
    workspace_id: uuid.UUID | None,
    *,
    assessment_id: uuid.UUID | None = None,
    asset_id: uuid.UUID | None = None,
) -> uuid.UUID:
    """Workspace for a list request: explicit, else the one owning the filtered
    assessment/asset (so a demo asset's findings load from any selected
    workspace), else the caller's own. Readability is still checked by the caller."""
    if workspace_id is not None:
        return workspace_id
    if assessment_id is None and asset_id is not None:
        assessment_id = db.scalar(select(Asset.assessment_id).where(Asset.id == asset_id))
    if assessment_id is not None:
        org_id = db.scalar(select(Assessment.organization_id).where(Assessment.id == assessment_id))
        if org_id is not None:
            return org_id
    return p.org_id


def can_create_assessment(p: Principal, org: Organization) -> bool:
    return can_write_org(p, org) and p.org_wide


def resolve_assessment(db: Session, p: Principal, assessment_id: uuid.UUID) -> AssessmentAccess:
    a = db.get(Assessment, assessment_id)
    if a is None:
        raise NotFoundError("Assessment not found.")
    org = db.get(Organization, a.organization_id)
    if org is None or not can_read_org(p, org):
        raise NotFoundError("Assessment not found.")
    membership = db.scalar(
        select(AssessmentMember).where(
            AssessmentMember.assessment_id == a.id, AssessmentMember.user_id == p.user.id
        )
    )
    visible = visible_assessment_ids(db, p, org)
    if visible is not None and a.id not in visible:
        raise NotFoundError("Assessment not found.")
    writable = can_write_org(p, org)
    caps = capabilities(
        writable=writable,
        org_wide=p.org_wide,
        role=membership.role if membership else None,
        status=a.status,
        demo=org.is_demo,
    )
    return AssessmentAccess(
        assessment=a,
        org=org,
        membership=membership,
        writable=writable,
        org_wide=p.org_wide,
        caps=caps,
    )


def require(condition: bool, message: str = "You do not have permission to do this.") -> None:
    if not condition:
        raise ForbiddenError(message)
