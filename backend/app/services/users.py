"""User administration within a workspace (creation, temporary passwords and
the team views are in `services/team.py`)."""

from __future__ import annotations

import uuid

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app.core.errors import ConflictError, NotFoundError
from app.models import Assessment, AssessmentMember, User
from app.models.enums import MemberRole, UserRole
from app.schemas.auth import UserUpdateIn
from app.services import audit
from app.services.access import Principal, require
from app.services.auth import revoke_user_sessions


def can_list_users(db: Session, p: Principal) -> bool:
    """The user directory is for people who assign teams: org-wide roles and
    analysts who lead at least one assessment in their workspace."""
    if p.org_wide:
        return True
    if p.role != UserRole.SECURITY_ANALYST:
        return False
    return (
        db.scalar(
            select(AssessmentMember.id)
            .join(Assessment, Assessment.id == AssessmentMember.assessment_id)
            .where(
                AssessmentMember.user_id == p.user.id,
                AssessmentMember.role == MemberRole.LEAD,
                Assessment.organization_id == p.org_id,
            )
            .limit(1)
        )
        is not None
    )


def list_users(db: Session, p: Principal, *, include_inactive: bool = False) -> list[User]:
    require(can_list_users(db, p), "You do not have permission to list users.")
    stmt = select(User).where(User.organization_id == p.org_id)
    if not include_inactive or not p.org_wide:
        stmt = stmt.where(User.is_active.is_(True))
    return list(db.scalars(stmt.order_by(func.lower(User.full_name))))


def admin_update_user(db: Session, p: Principal, user_id: uuid.UUID, data: UserUpdateIn) -> User:
    require(p.is_admin, "Only administrators can change users.")
    user = db.get(User, user_id)
    if user is None or user.organization_id != p.org_id:
        raise NotFoundError("User not found.")
    fields = data.model_fields_set
    losing_admin = user.role == UserRole.ADMINISTRATOR and (
        ("role" in fields and data.role != UserRole.ADMINISTRATOR)
        or ("is_active" in fields and data.is_active is False)
    )
    if losing_admin:
        others = db.scalar(
            select(func.count()).where(
                User.organization_id == p.org_id,
                User.role == UserRole.ADMINISTRATOR,
                User.is_active.is_(True),
                User.id != user.id,
            )
        )
        if not others:
            raise ConflictError("The workspace must keep at least one active administrator.")

    changes = {}
    for f in fields:
        new = getattr(data, f)
        if new is None:
            continue
        old = getattr(user, f)
        if new != old:
            changes[f] = {"from": getattr(old, "value", old), "to": getattr(new, "value", new)}
            setattr(user, f, new)
    if changes:
        if "is_active" in changes and user.is_active is False:
            revoke_user_sessions(db, user.id)
        if "role" in changes and user.role == UserRole.VIEWER:
            # Keep memberships consistent with read-only access.
            demoted = db.execute(
                update(AssessmentMember)
                .where(
                    AssessmentMember.user_id == user.id,
                    AssessmentMember.role != MemberRole.OBSERVER,
                )
                .values(role=MemberRole.OBSERVER)
            ).rowcount
            changes["memberships_set_to_observer"] = demoted
        if "role" in changes:
            # Privileges changed: force a fresh sign-in on every device.
            revoke_user_sessions(
                db, user.id, except_id=p.session.id if user.id == p.user.id else None
            )
        audit.record(
            db,
            organization_id=p.org_id,
            actor=p.user,
            action="user.updated",
            entity_type="user",
            entity_id=user.id,
            summary=f"Updated user {user.full_name} ({', '.join(sorted(changes))})",
            details={"changes": changes},
            ip_address=p.ip,
        )
    db.flush()
    return user
