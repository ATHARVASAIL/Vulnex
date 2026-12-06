"""Collaboration (Phase 11): team management, finding comments, ownership and
remediation, notifications, the audit-log viewer and integrations."""

import uuid
from datetime import date
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Path, Query, Request, Response
from sqlalchemy.orm import Session

from app.api.deps import AUTHENTICATED
from app.core.db import get_db
from app.models.enums import UserRole
from app.schemas.collaboration import (
    AuditFacets,
    AuditPage,
    BulkAssignIn,
    BulkAssignOut,
    CommentPage,
    FindingCommentEdit,
    FindingCommentIn,
    FindingCommentOut,
    IntegrationList,
    IntegrationOut,
    IntegrationUpdate,
    MarkReadIn,
    MarkReadOut,
    MentionCandidate,
    NotificationPage,
    RemediationSummary,
    SignedOutOut,
    TeamPage,
    TeamUserDetail,
    TemporaryPasswordOut,
    WorkspaceSecurityIn,
    WorkspaceSecurityOut,
)
from app.schemas.common import SINGLE_LINE
from app.services import audit_view, collaboration, integrations, notifications, team
from app.services.access import infer_workspace

router = APIRouter(tags=["collaboration"], dependencies=AUTHENTICATED)
PageNo = Annotated[int, Query(ge=1, le=10_000)]
Search = Annotated[str | None, Query(max_length=200, pattern=SINGLE_LINE)]
ActionFilter = Annotated[str | None, Query(max_length=100, pattern=r"^[a-z_]+(\.[a-z_]*)?$")]
EntityFilter = Annotated[str | None, Query(max_length=40, pattern=r"^[a-z_]+$")]


# -------------------------------------------------------------------- team
@router.get("/team/users", response_model=TeamPage)
def team_users(
    request: Request,
    db: Session = Depends(get_db),
    q: Search = None,
    role: UserRole | None = None,
    status: Literal["active", "inactive", "all"] = "active",
    page: PageNo = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 25,
):
    """The workspace's people (administrators and security managers)."""
    return team.list_team(
        db, request.state.principal, q=q, role=role, status=status, page=page, page_size=page_size
    )


@router.get("/team/users/{user_id}", response_model=TeamUserDetail)
def team_user(user_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    return team.user_detail(db, request.state.principal, user_id)


@router.get("/team/users/{user_id}/assignable-assessments")
def assignable(user_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    """Active assessments the person isn't on yet (for the assign dialog)."""
    return team.assignable_assessments(db, request.state.principal, user_id)


@router.post("/team/users/{user_id}/reset-password", response_model=TemporaryPasswordOut)
def reset_password(user_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    """A temporary password, shown once; every session of the person ends and
    they must choose their own password at the next sign-in. Audited."""
    out = team.reset_password(db, request.state.principal, user_id)
    db.commit()
    return out


@router.post("/team/users/{user_id}/reset-mfa", response_model=SignedOutOut)
def reset_mfa(user_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    """Turn off a person's two-step sign-in (lost phone); their sessions end."""
    out = team.reset_mfa(db, request.state.principal, user_id)
    db.commit()
    return out


@router.get("/team/security", response_model=WorkspaceSecurityOut)
def workspace_security(request: Request, db: Session = Depends(get_db)):
    return team.workspace_security(db, request.state.principal)


@router.patch("/team/security", response_model=WorkspaceSecurityOut)
def update_workspace_security(
    body: WorkspaceSecurityIn, request: Request, db: Session = Depends(get_db)
):
    out = team.set_workspace_security(db, request.state.principal, body.require_mfa)
    db.commit()
    return out


@router.post("/team/users/{user_id}/sign-out", response_model=SignedOutOut)
def sign_out(user_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    out = team.sign_out_everywhere(db, request.state.principal, user_id)
    db.commit()
    return out


# ---------------------------------------------------------------- comments
@router.get("/vulnerabilities/{vuln_id}/comments", response_model=CommentPage)
def comments(
    vuln_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    page: PageNo = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 50,
):
    return collaboration.list_comments(
        db, request.state.principal, vuln_id, page=page, page_size=page_size
    )


@router.post(
    "/vulnerabilities/{vuln_id}/comments", response_model=FindingCommentOut, status_code=201
)
def add_comment(
    vuln_id: uuid.UUID, body: FindingCommentIn, request: Request, db: Session = Depends(get_db)
):
    out = collaboration.add_comment(db, request.state.principal, vuln_id, body.body, body.notify)
    db.commit()
    return out


@router.patch("/finding-comments/{comment_id}", response_model=FindingCommentOut)
def edit_comment(
    comment_id: uuid.UUID, body: FindingCommentEdit, request: Request, db: Session = Depends(get_db)
):
    out = collaboration.edit_comment(db, request.state.principal, comment_id, body.body)
    db.commit()
    return out


@router.delete("/finding-comments/{comment_id}", status_code=204)
def delete_comment(comment_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    collaboration.delete_comment(db, request.state.principal, comment_id)
    db.commit()
    return Response(status_code=204)


@router.get(
    "/assessments/{assessment_id}/mention-candidates", response_model=list[MentionCandidate]
)
def mention_candidates(assessment_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    """People who can see the assessment and so can be notified from a comment."""
    return collaboration.mention_candidates(db, request.state.principal, assessment_id)


# ---------------------------------------------------- ownership and remediation
@router.post("/assessments/{assessment_id}/findings/assign", response_model=BulkAssignOut)
def assign(
    assessment_id: uuid.UUID, body: BulkAssignIn, request: Request, db: Session = Depends(get_db)
):
    out = collaboration.bulk_assign(db, request.state.principal, assessment_id, body)
    db.commit()
    return out


@router.get("/assessments/{assessment_id}/remediation", response_model=RemediationSummary)
def remediation(assessment_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    return collaboration.remediation_summary(db, request.state.principal, assessment_id)


# ----------------------------------------------------------- notifications
@router.get("/notifications", response_model=NotificationPage)
def list_notifications(
    request: Request,
    db: Session = Depends(get_db),
    unread_only: bool = False,
    page: PageNo = 1,
    page_size: Annotated[int, Query(ge=1, le=50)] = 20,
):
    return notifications.list_notifications(
        db, request.state.principal, unread_only=unread_only, page=page, page_size=page_size
    )


@router.get("/notifications/unread-count")
def unread(request: Request, db: Session = Depends(get_db)):
    return {"unread": notifications.unread_count(db, request.state.principal)}


@router.post("/notifications/read", response_model=MarkReadOut)
def mark_read(body: MarkReadIn, request: Request, db: Session = Depends(get_db)):
    p = request.state.principal
    n = notifications.mark_read(db, p, None if body.all else (body.ids or []))
    db.commit()
    return MarkReadOut(marked=n, unread=notifications.unread_count(db, p))


# --------------------------------------------------------------- audit log
def _audit_filters(
    q: Search = None,
    action: ActionFilter = None,
    entity_type: EntityFilter = None,
    actor_id: uuid.UUID | None = None,
    system_only: bool = False,
    assessment_id: uuid.UUID | None = None,
    date_from: date | None = None,
    date_to: date | None = None,
) -> dict:
    return dict(
        q=q,
        action=action,
        entity_type=entity_type,
        actor_id=actor_id,
        system_only=system_only,
        assessment_id=assessment_id,
        date_from=date_from,
        date_to=date_to,
    )


@router.get("/audit-logs", response_model=AuditPage)
def audit_logs(
    request: Request,
    db: Session = Depends(get_db),
    filters: dict = Depends(_audit_filters),
    page: PageNo = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 50,
):
    """The workspace's audit log, newest first (administrators and managers)."""
    return audit_view.list_entries(
        db, request.state.principal, page=page, page_size=page_size, **filters
    )


@router.get("/audit-logs/facets", response_model=AuditFacets)
def audit_facets(request: Request, db: Session = Depends(get_db)):
    return audit_view.facets(db, request.state.principal)


@router.get("/audit-logs/export")
def audit_export(
    request: Request, db: Session = Depends(get_db), filters: dict = Depends(_audit_filters)
):
    """CSV of the filtered entries (at most 50,000). The export is audited."""
    data, _n = audit_view.export_csv(db, request.state.principal, **filters)
    db.commit()
    return Response(
        content=data,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="vulnex-audit-log.csv"'},
    )


# ------------------------------------------------------------ integrations
@router.get("/integrations", response_model=IntegrationList)
def list_integrations(
    request: Request, db: Session = Depends(get_db), workspace_id: uuid.UUID | None = None
):
    """The tools VULNEX takes results from. Every one is a file import today."""
    p = request.state.principal
    return integrations.list_integrations(db, p, infer_workspace(db, p, workspace_id))


@router.patch("/integrations/{key}", response_model=IntegrationOut)
def update_integration(
    key: Annotated[str, Path(max_length=40, pattern=r"^[a-z_]+$")],
    body: IntegrationUpdate,
    request: Request,
    db: Session = Depends(get_db),
):
    out = integrations.set_enabled(db, request.state.principal, key, body.enabled)
    db.commit()
    return out
