"""In-app notifications (Phase 11).

A notification is a short notice for one user that points at a finding, a
report or an assessment. It is written in the same transaction as the change
that caused it. Listing re-checks access: a notice about an assessment the user
can no longer see is not shown (it stays stored until pruned).

Nothing is sent outside VULNEX (no e-mail); see DEVELOPMENT_STATUS.md.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.orm import Session

from app.models import Assessment, Notification, Organization, User
from app.models.enums import NotificationKind
from app.schemas.collaboration import NotificationOut, NotificationPage
from app.services.access import Principal, visible_assessment_ids
from app.services.auth import as_utc
from app.services.vulniq.redact import redact

MAX_PAGE_SIZE = 50
TITLE_MAX = 300


def notify(
    db: Session,
    *,
    organization_id: uuid.UUID,
    user_ids: Iterable[uuid.UUID | None],
    kind: NotificationKind,
    title: str,
    entity_type: str,
    entity_id: uuid.UUID | None,
    assessment_id: uuid.UUID | None,
    actor: User | None,
) -> int:
    """Notify active users of the workspace; never the person who acted."""
    ids = {u for u in user_ids if u is not None and (actor is None or u != actor.id)}
    if not ids:
        return 0
    org = db.get(Organization, organization_id)
    if org is None or org.is_demo:
        return 0
    recipients = db.scalars(
        select(User.id).where(
            User.id.in_(ids), User.organization_id == organization_id, User.is_active.is_(True)
        )
    ).all()
    text = redact(title, prose=True)[0].replace("\n", " ").strip()
    if len(text) > TITLE_MAX:
        text = text[: TITLE_MAX - 1] + "…"
    now = datetime.now(UTC)
    for uid in recipients:
        db.add(
            Notification(
                organization_id=organization_id,
                user_id=uid,
                assessment_id=assessment_id,
                actor_id=actor.id if actor else None,
                kind=kind,
                entity_type=entity_type,
                entity_id=entity_id,
                title=text,
                created_at=now,
            )
        )
    return len(recipients)


def _visible_filter(db: Session, p: Principal) -> list:
    org = db.get(Organization, p.org_id)
    visible = visible_assessment_ids(db, p, org)
    cond = [Notification.user_id == p.user.id]
    if visible is not None:
        cond.append(
            or_(
                Notification.assessment_id.is_(None),
                Notification.assessment_id.in_(visible or {uuid.UUID(int=0)}),
            )
        )
    return cond


def unread_count(db: Session, p: Principal) -> int:
    cond = _visible_filter(db, p)
    return (
        db.scalar(
            select(func.count())
            .select_from(Notification)
            .where(*cond, Notification.read_at.is_(None))
        )
        or 0
    )


def list_notifications(
    db: Session, p: Principal, *, unread_only: bool = False, page: int = 1, page_size: int = 20
) -> NotificationPage:
    page = max(page, 1)
    page_size = min(max(page_size, 1), MAX_PAGE_SIZE)
    cond = _visible_filter(db, p)
    if unread_only:
        cond.append(Notification.read_at.is_(None))
    total = db.scalar(select(func.count()).select_from(Notification).where(*cond)) or 0
    rows = db.execute(
        select(Notification, User.full_name, Assessment.name)
        .outerjoin(User, User.id == Notification.actor_id)
        .outerjoin(Assessment, Assessment.id == Notification.assessment_id)
        .where(*cond)
        .order_by(Notification.created_at.desc(), Notification.id)
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    return NotificationPage(
        items=[
            NotificationOut(
                id=n.id,
                kind=n.kind,
                title=n.title,
                entity_type=n.entity_type,
                entity_id=n.entity_id,
                assessment_id=n.assessment_id,
                assessment_name=a_name,
                actor=actor_name,
                created_at=as_utc(n.created_at),
                read=n.read_at is not None,
            )
            for n, actor_name, a_name in rows
        ],
        total=total,
        page=page,
        page_size=page_size,
        unread=unread_count(db, p),
    )


def mark_read(db: Session, p: Principal, ids: list[uuid.UUID] | None) -> int:
    """Mark the given notifications (or all of them) as read. Only the caller's."""
    stmt = update(Notification).where(
        Notification.user_id == p.user.id, Notification.read_at.is_(None)
    )
    if ids is not None:
        if not ids:
            return 0
        stmt = stmt.where(Notification.id.in_(ids))
    return db.execute(stmt.values(read_at=datetime.now(UTC))).rowcount or 0


def prune(db: Session, *, days: int) -> int:
    """Delete notifications older than `days` (CLI `prune-notifications`)."""
    cutoff = datetime.now(UTC) - timedelta(days=days)
    return db.execute(delete(Notification).where(Notification.created_at < cutoff)).rowcount or 0
