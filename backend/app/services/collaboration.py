"""Collaboration on findings (Phase 11): comments, ownership and remediation.

* Comments live in the shared `comments` table (entity_type "vulnerability").
  Everyone who can read the finding reads them; credentials in them are masked
  for people who may not reveal evidence (observers), as finding text is.
  Testers, reviewers, leads and managers comment; authors edit and delete their
  own, leads and managers delete any.
* Owners are assigned one by one (finding form) or in bulk; each change is in
  the finding's history and the new owner is notified.
* The remediation summary is computed on request from live findings.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.errors import ForbiddenError, NotFoundError, ValidationFailed
from app.models import AssessmentMember, Comment, User, Vulnerability
from app.models.enums import FindingStatus, NotificationKind, Severity
from app.schemas.collaboration import (
    BulkAssignIn,
    BulkAssignOut,
    CommentAuthor,
    CommentPage,
    FindingCommentOut,
    MentionCandidate,
    OwnerLoad,
    RemediationItem,
    RemediationSummary,
)
from app.services import audit
from app.services.access import ORG_WIDE_ROLES, AssessmentAccess, Principal, resolve_assessment
from app.services.auth import as_utc
from app.services.notifications import notify
from app.services.vulnerabilities import (
    OPEN_STATUSES,
    SEVERITY_RANK,
    _check_owner,
    resolve_vulnerability,
    today_utc,
)
from app.services.vulniq.redact import redact

ENTITY = "vulnerability"
COMMENT_PAGE_MAX = 100
DUE_SOON_DAYS = 14
OWNERS_SHOWN = 50
OVERDUE_SHOWN = 20


# ---------------------------------------------------------------- comments
def _comment_out(
    c: Comment, names: dict[uuid.UUID, str], p: Principal, acc: AssessmentAccess
) -> FindingCommentOut:
    reveal = acc.caps.reveal_evidence
    body, changed = (c.body, False) if reveal else redact(c.body, prose=True)
    mine = c.author_id == p.user.id
    return FindingCommentOut(
        id=c.id,
        author=CommentAuthor(id=c.author_id, name=names[c.author_id])
        if c.author_id in names
        else None,
        body=body,
        masked=bool(changed),
        created_at=as_utc(c.created_at),
        edited_at=as_utc(c.edited_at),
        can_edit=mine and acc.caps.comment,
        can_delete=(mine and acc.caps.comment) or acc.caps.delete_findings,
    )


def _names(db: Session, ids) -> dict[uuid.UUID, str]:
    ids = {i for i in ids if i}
    if not ids:
        return {}
    return dict(db.execute(select(User.id, User.full_name).where(User.id.in_(ids))).all())


def list_comments(
    db: Session, p: Principal, vuln_id: uuid.UUID, *, page: int = 1, page_size: int = 50
) -> CommentPage:
    v, acc = resolve_vulnerability(db, p, vuln_id)
    page = max(page, 1)
    page_size = min(max(page_size, 1), COMMENT_PAGE_MAX)
    where = (Comment.entity_type == ENTITY, Comment.entity_id == v.id)
    total = db.scalar(select(func.count()).select_from(Comment).where(*where)) or 0
    rows = db.scalars(
        select(Comment)
        .where(*where)
        .order_by(Comment.created_at.desc(), Comment.id)
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    names = _names(db, (c.author_id for c in rows))
    return CommentPage(
        items=[_comment_out(c, names, p, acc) for c in rows],
        total=total,
        page=page,
        page_size=page_size,
        can_comment=acc.caps.comment,
    )


def _readers(db: Session, acc: AssessmentAccess) -> dict[uuid.UUID, tuple[str, str]]:
    """Active users of the workspace who can read the assessment: id → (name, role)."""
    rows = db.execute(
        select(User.id, User.full_name, User.role, AssessmentMember.role)
        .outerjoin(
            AssessmentMember,
            (AssessmentMember.user_id == User.id)
            & (AssessmentMember.assessment_id == acc.assessment.id),
        )
        .where(
            User.organization_id == acc.org.id,
            User.is_active.is_(True),
            or_(User.role.in_(ORG_WIDE_ROLES), AssessmentMember.id.is_not(None)),
        )
        .order_by(func.lower(User.full_name))
    ).all()
    return {
        uid: (name, member_role.value if member_role else workspace_role.value)
        for uid, name, workspace_role, member_role in rows
    }


def mention_candidates(
    db: Session, p: Principal, assessment_id: uuid.UUID
) -> list[MentionCandidate]:
    acc = resolve_assessment(db, p, assessment_id)
    acc.require("comment", "You do not have permission to comment in this assessment.")
    return [
        MentionCandidate(id=uid, name=name, role=role)
        for uid, (name, role) in _readers(db, acc).items()
        if uid != p.user.id
    ][:500]


def add_comment(
    db: Session, p: Principal, vuln_id: uuid.UUID, body: str, notify_ids: list[uuid.UUID]
) -> FindingCommentOut:
    v, acc = resolve_vulnerability(db, p, vuln_id)
    acc.require("comment", "You do not have permission to comment on findings here.")
    mentioned = list(dict.fromkeys(notify_ids))
    if mentioned:
        readers = _readers(db, acc)
        unknown = [str(u) for u in mentioned if u not in readers]
        if unknown:
            raise ValidationFailed(
                "Only people who can see this assessment can be notified.",
                details=[{"loc": ["body", "notify"], "msg": "Not on this assessment's team."}],
            )
    c = Comment(
        assessment_id=v.assessment_id,
        entity_type=ENTITY,
        entity_id=v.id,
        author_id=p.user.id,
        body=body,
    )
    db.add(c)
    db.flush()
    audit.record(
        db,
        organization_id=acc.org.id,
        assessment_id=v.assessment_id,
        actor=p.user,
        action="vulnerability.commented",
        entity_type=ENTITY,
        entity_id=v.id,
        summary=f"Commented on {v.finding_ref}",
        details={"comment_id": str(c.id), "notified": len(mentioned)},
        ip_address=p.ip,
    )
    common = dict(
        organization_id=acc.org.id,
        entity_type=ENTITY,
        entity_id=v.id,
        assessment_id=v.assessment_id,
        actor=p.user,
    )
    notify(
        db,
        user_ids=mentioned,
        kind=NotificationKind.MENTION,
        title=f"{p.user.full_name} asked for your attention on {v.finding_ref} “{v.title}”",
        **common,
    )
    if v.owner_id and v.owner_id not in mentioned:
        notify(
            db,
            user_ids=[v.owner_id],
            kind=NotificationKind.COMMENT,
            title=f"{p.user.full_name} commented on {v.finding_ref} “{v.title}”, which you own",
            **common,
        )
    db.flush()
    return _comment_out(c, {p.user.id: p.user.full_name}, p, acc)


def _locked_comment(db: Session, p: Principal, comment_id: uuid.UUID):
    # Access first, lock second: a comment the caller can't see (another
    # workspace or assessment) is never locked, not even briefly (review R3).
    target = db.execute(
        select(Comment.entity_type, Comment.entity_id).where(Comment.id == comment_id)
    ).first()
    if target is None or target.entity_type != ENTITY:
        raise NotFoundError("Comment not found.")
    try:
        v, acc = resolve_vulnerability(db, p, target.entity_id)
    except NotFoundError as exc:
        raise NotFoundError("Comment not found.") from exc
    c = db.scalars(
        select(Comment)
        .where(Comment.id == comment_id, Comment.entity_id == v.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).first()
    if c is None:  # deleted by a concurrent request
        raise NotFoundError("Comment not found.")
    return c, v, acc


def edit_comment(db: Session, p: Principal, comment_id: uuid.UUID, body: str) -> FindingCommentOut:
    c, v, acc = _locked_comment(db, p, comment_id)
    if c.author_id != p.user.id:
        raise ForbiddenError("Only the author can edit a comment.")
    acc.require("comment", "You do not have permission to comment on findings here.")
    if c.body != body:
        c.body = body
        c.edited_at = datetime.now(UTC)
        audit.record(
            db,
            organization_id=acc.org.id,
            assessment_id=v.assessment_id,
            actor=p.user,
            action="vulnerability.comment_edited",
            entity_type=ENTITY,
            entity_id=v.id,
            summary=f"Edited a comment on {v.finding_ref}",
            details={"comment_id": str(c.id)},
            ip_address=p.ip,
        )
    db.flush()
    return _comment_out(c, {p.user.id: p.user.full_name}, p, acc)


def delete_comment(db: Session, p: Principal, comment_id: uuid.UUID) -> None:
    c, v, acc = _locked_comment(db, p, comment_id)
    if not (c.author_id == p.user.id and acc.caps.comment):
        acc.require("delete_findings", "Only the author, leads and managers can delete a comment.")
    audit.record(
        db,
        organization_id=acc.org.id,
        assessment_id=v.assessment_id,
        actor=p.user,
        action="vulnerability.comment_deleted",
        entity_type=ENTITY,
        entity_id=v.id,
        summary=f"Deleted a comment on {v.finding_ref}",
        details={"comment_id": str(c.id)},
        ip_address=p.ip,
    )
    db.delete(c)
    db.flush()


# --------------------------------------------------------------- ownership
def bulk_assign(
    db: Session, p: Principal, assessment_id: uuid.UUID, data: BulkAssignIn
) -> BulkAssignOut:
    acc = resolve_assessment(db, p, assessment_id)
    acc.require("write_findings", "You do not have permission to assign findings here.")
    _check_owner(db, acc, data.owner_id)
    ids = sorted(set(data.finding_ids))
    # Rows locked in id order, like every other multi-finding change.
    rows = db.scalars(
        select(Vulnerability)
        .where(Vulnerability.id.in_(ids), Vulnerability.assessment_id == acc.assessment.id)
        .order_by(Vulnerability.id)
        .with_for_update(key_share=True)
        .execution_options(populate_existing=True)
    ).all()
    if len(rows) != len(ids):
        raise ValidationFailed(
            f"{len(ids) - len(rows)} of the findings are not in this assessment.",
            details=[{"loc": ["body", "finding_ids"], "msg": "Unknown finding."}],
        )
    owner_name = (
        db.scalar(select(User.full_name).where(User.id == data.owner_id)) if data.owner_id else None
    )
    changed = []
    for v in rows:
        if v.owner_id == data.owner_id:
            continue
        old = v.owner_id
        v.owner_id = data.owner_id
        changed.append(v)
        audit.record(
            db,
            organization_id=acc.org.id,
            assessment_id=v.assessment_id,
            actor=p.user,
            action="vulnerability.updated",
            entity_type=ENTITY,
            entity_id=v.id,
            summary=f"Updated {v.finding_ref} (owner_id)"
            + (f": assigned to {owner_name}" if owner_name else ": unassigned"),
            details={
                "changes": {
                    "owner_id": {
                        "from": str(old) if old else None,
                        "to": str(data.owner_id) if data.owner_id else None,
                    }
                },
                "bulk": True,
            },
            ip_address=p.ip,
        )
    if changed and data.owner_id:
        first = changed[0]
        title = (
            f"{p.user.full_name} assigned {first.finding_ref} “{first.title}” to you"
            if len(changed) == 1
            else f"{p.user.full_name} assigned {len(changed)} findings in "
            f"{acc.assessment.name} to you"
        )
        notify(
            db,
            organization_id=acc.org.id,
            user_ids=[data.owner_id],
            kind=NotificationKind.FINDING_ASSIGNED,
            title=title,
            entity_type=ENTITY if len(changed) == 1 else "assessment",
            entity_id=first.id if len(changed) == 1 else acc.assessment.id,
            assessment_id=acc.assessment.id,
            actor=p.user,
        )
    db.flush()
    return BulkAssignOut(updated=len(changed), unchanged=len(rows) - len(changed))


# ------------------------------------------------------------- remediation
def remediation_summary(db: Session, p: Principal, assessment_id: uuid.UUID) -> RemediationSummary:
    acc = resolve_assessment(db, p, assessment_id)
    today = today_utc()
    live = (
        Vulnerability.assessment_id == acc.assessment.id,
        Vulnerability.duplicate_of_id.is_(None),
    )
    by_status = dict(
        db.execute(
            select(Vulnerability.status, func.count()).where(*live).group_by(Vulnerability.status)
        ).all()
    )
    open_cond = (*live, Vulnerability.status.in_(OPEN_STATUSES))
    overdue_cond = (*open_cond, Vulnerability.remediation_due_date < today)

    def count(*cond) -> int:
        return db.scalar(select(func.count()).select_from(Vulnerability).where(*cond)) or 0

    # Open and overdue findings per owner (two grouped queries, portable).
    open_by_owner = dict(
        db.execute(
            select(Vulnerability.owner_id, func.count())
            .where(*open_cond)
            .group_by(Vulnerability.owner_id)
        ).all()
    )
    overdue_by_owner = dict(
        db.execute(
            select(Vulnerability.owner_id, func.count())
            .where(*overdue_cond)
            .group_by(Vulnerability.owner_id)
        ).all()
    )
    names = _names(db, open_by_owner)
    owners = sorted(
        (
            OwnerLoad(
                owner_id=oid,
                name=names.get(oid, "Former user") if oid else "Unassigned",
                open=n,
                overdue=overdue_by_owner.get(oid, 0),
            )
            for oid, n in open_by_owner.items()
        ),
        key=lambda o: (o.owner_id is None, -o.overdue, -o.open, o.name.lower()),
    )[:OWNERS_SHOWN]
    overdue_rows = db.execute(
        select(Vulnerability, User.full_name)
        .outerjoin(User, User.id == Vulnerability.owner_id)
        .where(*overdue_cond)
        .order_by(Vulnerability.remediation_due_date, SEVERITY_RANK, Vulnerability.id)
        .limit(OVERDUE_SHOWN)
    ).all()
    return RemediationSummary(
        by_status={s: by_status.get(s, 0) for s in FindingStatus},
        open=count(*open_cond),
        overdue=count(*overdue_cond),
        due_soon=count(
            *open_cond,
            Vulnerability.remediation_due_date >= today,
            Vulnerability.remediation_due_date <= today + timedelta(days=DUE_SOON_DAYS),
        ),
        without_due_date=count(*open_cond, Vulnerability.remediation_due_date.is_(None)),
        unassigned=count(*open_cond, Vulnerability.owner_id.is_(None)),
        owners=owners,
        overdue_items=[
            RemediationItem(
                id=v.id,
                finding_ref=v.finding_ref,
                title=v.title,
                severity=Severity(v.severity),
                status=v.status,
                owner=name,
                due=v.remediation_due_date,
                days_overdue=(today - v.remediation_due_date).days,
            )
            for v, name in overdue_rows
        ],
        today=today,
    )


def owned_counts(db: Session, user_id: uuid.UUID, assessment_ids=None) -> tuple[int, int]:
    """(open, overdue) live findings a user owns, optionally within some assessments."""
    cond = [
        Vulnerability.owner_id == user_id,
        Vulnerability.duplicate_of_id.is_(None),
        Vulnerability.status.in_(OPEN_STATUSES),
    ]
    if assessment_ids is not None:
        cond.append(Vulnerability.assessment_id.in_(assessment_ids or {uuid.UUID(int=0)}))
    open_n = db.scalar(select(func.count()).select_from(Vulnerability).where(*cond)) or 0
    overdue_n = (
        db.scalar(
            select(func.count())
            .select_from(Vulnerability)
            .where(*cond, Vulnerability.remediation_due_date < today_utc())
        )
        or 0
    )
    return open_n, overdue_n


__all__ = [
    "add_comment",
    "bulk_assign",
    "delete_comment",
    "edit_comment",
    "list_comments",
    "mention_candidates",
    "owned_counts",
    "remediation_summary",
]
