"""Assessment management: CRUD, membership and activity history.

Every write records an audit entry in the same transaction. Callers (routers)
commit; services only flush.
"""

from __future__ import annotations

import uuid
from typing import Any, NamedTuple

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.errors import ConflictError, NotFoundError, ValidationFailed
from app.models import Assessment, AssessmentMember, Asset, AuditLog, User, Vulnerability
from app.models.enums import AssessmentStatus, AssessmentType, MemberRole, UserRole
from app.schemas.assessment import (
    AssessmentCreate,
    AssessmentDetail,
    AssessmentOut,
    AssessmentUpdate,
    MemberIn,
    MemberOut,
    MemberUpdate,
    MyPermissions,
)
from app.schemas.common import Page
from app.schemas.dashboard import ActivityItem
from app.services import audit
from app.services.access import (
    AssessmentAccess,
    Principal,
    can_create_assessment,
    can_write_org,
    capabilities,
    get_readable_org,
    require,
    resolve_assessment,
    visible_assessment_ids,
)
from app.services.auth import as_utc

MAX_PAGE_SIZE = 100
SHORT_FIELDS = (
    "name",
    "client_name",
    "application_name",
    "assessment_type",
    "environment",
    "start_date",
    "end_date",
    "status",
)
LONG_FIELDS = ("scope", "description")


def _like(q: str) -> str:
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def _counts(db: Session, ids: list[uuid.UUID]) -> dict[uuid.UUID, dict[str, int]]:
    out: dict[uuid.UUID, dict[str, int]] = {i: {"m": 0, "a": 0, "v": 0} for i in ids}
    if not ids:
        return out
    for key, model, extra in (
        ("m", AssessmentMember, None),
        ("a", Asset, None),
        ("v", Vulnerability, Vulnerability.duplicate_of_id.is_(None)),
    ):
        stmt = select(model.assessment_id, func.count()).where(model.assessment_id.in_(ids))
        if extra is not None:
            stmt = stmt.where(extra)
        for aid, n in db.execute(stmt.group_by(model.assessment_id)):
            out[aid][key] = n
    return out


def _to_out(
    db: Session,
    a: Assessment,
    *,
    perms: MyPermissions,
    my_role: MemberRole | None,
    counts: dict[str, int],
    creator: str | None,
) -> dict[str, Any]:
    return dict(
        id=a.id,
        organization_id=a.organization_id,
        name=a.name,
        client_name=a.client_name,
        application_name=a.application_name,
        assessment_type=a.assessment_type,
        environment=a.environment,
        scope=a.scope,
        start_date=a.start_date,
        end_date=a.end_date,
        status=a.status,
        description=a.description,
        created_at=as_utc(a.created_at),
        updated_at=as_utc(a.updated_at),
        created_by_name=creator,
        member_count=counts["m"],
        asset_count=counts["a"],
        vulnerability_count=counts["v"],
        my_role=my_role,
        permissions=perms,
    )


def _perms_from(caps) -> MyPermissions:
    return MyPermissions(**{k: getattr(caps, k) for k in MyPermissions.model_fields})


def _perms(acc: AssessmentAccess) -> MyPermissions:
    return _perms_from(acc.caps)


def _members(db: Session, assessment_id: uuid.UUID) -> list[MemberOut]:
    rows = db.execute(
        select(AssessmentMember, User)
        .join(User, User.id == AssessmentMember.user_id)
        .where(AssessmentMember.assessment_id == assessment_id)
        .order_by(AssessmentMember.role, User.full_name)
    ).all()
    return [
        MemberOut(
            user_id=u.id,
            full_name=u.full_name,
            email=u.email,
            user_role=u.role.value,
            role=m.role,
            is_active=u.is_active,
            added_at=as_utc(m.added_at),
        )
        for m, u in rows
    ]


def detail(db: Session, acc: AssessmentAccess) -> AssessmentDetail:
    a = acc.assessment
    creator = (
        db.scalar(select(User.full_name).where(User.id == a.created_by_id))
        if a.created_by_id
        else None
    )
    base = _to_out(
        db,
        a,
        perms=_perms(acc),
        my_role=acc.membership.role if acc.membership else None,
        counts=_counts(db, [a.id])[a.id],
        creator=creator,
    )
    return AssessmentDetail(**base, members=_members(db, a.id))


def get_detail(db: Session, p: Principal, assessment_id: uuid.UUID) -> AssessmentDetail:
    return detail(db, resolve_assessment(db, p, assessment_id))


# ----------------------------------------------------------------------- list
def list_assessments(
    db: Session,
    p: Principal,
    organization_id: uuid.UUID,
    *,
    q: str | None = None,
    status: list[AssessmentStatus] | None = None,
    assessment_type: list[AssessmentType] | None = None,
    sort: str = "updated",
    page: int = 1,
    page_size: int = 25,
) -> Page[AssessmentOut]:
    org = get_readable_org(db, p, organization_id)
    page = max(page, 1)
    page_size = min(max(page_size, 1), MAX_PAGE_SIZE)

    stmt = select(Assessment).where(Assessment.organization_id == org.id)
    visible = visible_assessment_ids(db, p, org)
    if visible is not None:
        stmt = stmt.where(Assessment.id.in_(visible or {uuid.UUID(int=0)}))
    if q and q.strip():
        pat = _like(q.strip())
        stmt = stmt.where(
            or_(
                Assessment.name.ilike(pat, escape="\\"),
                Assessment.client_name.ilike(pat, escape="\\"),
                Assessment.application_name.ilike(pat, escape="\\"),
            )
        )
    if status:
        stmt = stmt.where(Assessment.status.in_(status))
    if assessment_type:
        stmt = stmt.where(Assessment.assessment_type.in_(assessment_type))

    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    order = {
        "updated": (Assessment.updated_at.desc(), Assessment.name),
        "name": (func.lower(Assessment.name), Assessment.id),
        "start_date": (Assessment.start_date.desc().nulls_last(), Assessment.name),
        "status": (Assessment.status, Assessment.name),
    }.get(sort)
    if order is None:
        raise ValidationFailed("sort must be one of updated, name, start_date, status.")
    rows = db.scalars(stmt.order_by(*order).offset((page - 1) * page_size).limit(page_size)).all()

    ids = [a.id for a in rows]
    counts = _counts(db, ids)
    my_roles = (
        dict(
            db.execute(
                select(AssessmentMember.assessment_id, AssessmentMember.role).where(
                    AssessmentMember.user_id == p.user.id, AssessmentMember.assessment_id.in_(ids)
                )
            ).all()
        )
        if ids
        else {}
    )
    creators = (
        dict(
            db.execute(
                select(User.id, User.full_name).where(
                    User.id.in_({a.created_by_id for a in rows if a.created_by_id})
                )
            ).all()
        )
        if rows
        else {}
    )
    writable = can_write_org(p, org)
    items = []
    for a in rows:
        role = my_roles.get(a.id)
        caps = capabilities(writable=writable, org_wide=p.org_wide, role=role, status=a.status)
        items.append(
            AssessmentOut(
                **_to_out(
                    db,
                    a,
                    perms=_perms_from(caps),
                    my_role=role,
                    counts=counts[a.id],
                    creator=creators.get(a.created_by_id),
                )
            )
        )
    return Page[AssessmentOut](items=items, total=total, page=page, page_size=page_size)


# --------------------------------------------------------------------- writes
def _name_taken(
    db: Session, org_id: uuid.UUID, name: str, exclude: uuid.UUID | None = None
) -> bool:
    stmt = select(Assessment.id).where(
        Assessment.organization_id == org_id, func.lower(Assessment.name) == name.lower()
    )
    if exclude:
        stmt = stmt.where(Assessment.id != exclude)
    return db.scalar(stmt) is not None


def create_assessment(db: Session, p: Principal, data: AssessmentCreate) -> AssessmentDetail:
    org = get_readable_org(db, p, p.org_id)
    require(
        can_create_assessment(p, org),
        "Only administrators and security managers can create assessments.",
    )
    if _name_taken(db, org.id, data.name):
        raise ConflictError("An assessment with this name already exists in this workspace.")
    a = Assessment(organization_id=org.id, created_by_id=p.user.id, **data.model_dump())
    db.add(a)
    db.flush()
    db.add(AssessmentMember(assessment_id=a.id, user_id=p.user.id, role=MemberRole.LEAD))
    audit.record(
        db,
        organization_id=org.id,
        assessment_id=a.id,
        actor=p.user,
        action="assessment.created",
        entity_type="assessment",
        entity_id=a.id,
        summary=f"Created assessment “{a.name}”",
        details={"assessment_type": a.assessment_type.value, "status": a.status.value},
        ip_address=p.ip,
    )
    db.flush()
    return get_detail(db, p, a.id)


def _fmt(v: Any) -> Any:
    return v.value if hasattr(v, "value") else (v.isoformat() if hasattr(v, "isoformat") else v)


def update_assessment(
    db: Session, p: Principal, assessment_id: uuid.UUID, data: AssessmentUpdate
) -> AssessmentDetail:
    acc = resolve_assessment(db, p, assessment_id)
    require(acc.can_edit, "You do not have permission to edit this assessment.")
    a = acc.assessment
    fields = data.model_fields_set
    if a.status == AssessmentStatus.ARCHIVED and fields - {"status"}:
        raise ConflictError("Archived assessments are read-only. Change the status to edit them.")

    start = data.start_date if "start_date" in fields else a.start_date
    end = data.end_date if "end_date" in fields else a.end_date
    if start and end and end < start:
        raise ValidationFailed(
            "End date must be on or after start date.",
            details=[{"loc": ["body", "end_date"], "msg": "Must be on or after the start date."}],
        )
    if (
        "name" in fields
        and data.name != a.name
        and _name_taken(db, a.organization_id, data.name, a.id)
    ):
        raise ConflictError("An assessment with this name already exists in this workspace.")

    changes: dict[str, Any] = {}
    for f in fields:
        new = getattr(data, f)
        old = getattr(a, f)
        if new == old:
            continue
        changes[f] = {"changed": True} if f in LONG_FIELDS else {"from": _fmt(old), "to": _fmt(new)}
        setattr(a, f, new)
    if changes:
        action = "assessment.status_changed" if set(changes) == {"status"} else "assessment.updated"
        summary = (
            f"Changed status of “{a.name}” to {a.status.value.replace('_', ' ')}"
            if action == "assessment.status_changed"
            else f"Updated assessment “{a.name}” ({', '.join(sorted(changes))})"
        )
        audit.record(
            db,
            organization_id=a.organization_id,
            assessment_id=a.id,
            actor=p.user,
            action=action,
            entity_type="assessment",
            entity_id=a.id,
            summary=summary,
            details={"changes": changes},
            ip_address=p.ip,
        )
    db.flush()
    db.refresh(a)
    return detail(db, resolve_assessment(db, p, a.id))


class StoredFiles(NamedTuple):
    evidence: list[str]  # keys in the evidence storage
    reports: list[str]  # keys in the report storage


def delete_assessment(db: Session, p: Principal, assessment_id: uuid.UUID) -> StoredFiles:
    """Returns the stored files to remove once the deletion has committed."""
    acc = resolve_assessment(db, p, assessment_id)
    require(acc.can_delete, "Only administrators and security managers can delete assessments.")
    a = acc.assessment
    # Wait for uploads in progress (they hold this row FOR NO KEY UPDATE) before
    # listing the files, so a file committed meanwhile is listed and removed too;
    # later uploads find the assessment gone.
    db.execute(select(Assessment.id).where(Assessment.id == a.id).with_for_update())
    counts = _counts(db, [a.id])[a.id]
    # Recorded without assessment_id: the audit trail must outlive the assessment.
    audit.record(
        db,
        organization_id=a.organization_id,
        actor=p.user,
        action="assessment.deleted",
        entity_type="assessment",
        entity_id=a.id,
        summary=f"Deleted assessment “{a.name}”",
        details={
            "name": a.name,
            "client_name": a.client_name,
            "assets": counts["a"],
            "vulnerabilities": counts["v"],
        },
        ip_address=p.ip,
    )
    from app.services.evidence.library import storage_keys_of_assessment
    from app.services.reportforge.artifacts import keys_of_assessment

    files = StoredFiles(storage_keys_of_assessment(db, a.id), keys_of_assessment(db, a.id))
    db.delete(a)
    db.flush()
    return files


# -------------------------------------------------------------------- members
def add_member(
    db: Session, p: Principal, assessment_id: uuid.UUID, data: MemberIn
) -> list[MemberOut]:
    acc = resolve_assessment(db, p, assessment_id)
    require(acc.can_manage_members, "You do not have permission to manage members.")
    a = acc.assessment
    user = db.get(User, data.user_id)
    # Users from other workspaces are reported exactly like non-existent ones.
    if user is None or user.organization_id != a.organization_id:
        raise NotFoundError("User not found.")
    if not user.is_active:
        raise ValidationFailed("Deactivated users cannot be added to assessments.")
    _check_role_fits(user, data.role)
    exists = db.scalar(
        select(AssessmentMember.id).where(
            AssessmentMember.assessment_id == a.id, AssessmentMember.user_id == user.id
        )
    )
    if exists:
        raise ConflictError(f"{user.full_name} is already a member of this assessment.")
    db.add(AssessmentMember(assessment_id=a.id, user_id=user.id, role=data.role))
    audit.record(
        db,
        organization_id=a.organization_id,
        assessment_id=a.id,
        actor=p.user,
        action="assessment.member_added",
        entity_type="user",
        entity_id=user.id,
        summary=f"Added {user.full_name} to “{a.name}” as {data.role.value}",
        details={"role": data.role.value},
        ip_address=p.ip,
    )
    from app.models.enums import NotificationKind
    from app.services.notifications import notify

    notify(
        db,
        organization_id=a.organization_id,
        user_ids=[user.id],
        kind=NotificationKind.ASSESSMENT_ASSIGNED,
        title=f"{p.user.full_name} added you to “{a.name}” as {data.role.value}",
        entity_type="assessment",
        entity_id=a.id,
        assessment_id=a.id,
        actor=p.user,
    )
    db.flush()
    return _members(db, a.id)


def _check_role_fits(user: User, role: MemberRole) -> None:
    """Read-only Viewers can only be observers: a 'lead' or 'tester' badge on a
    user who cannot change anything would misrepresent who is doing the work."""
    if user.role == UserRole.VIEWER and role != MemberRole.OBSERVER:
        raise ValidationFailed(
            "Read-only Viewers can only be added as observers.",
            details=[{"loc": ["body", "role"], "msg": "Viewers can only be observers."}],
        )


def _membership(db: Session, a: Assessment, user_id: uuid.UUID) -> tuple[AssessmentMember, User]:
    row = db.execute(
        select(AssessmentMember, User)
        .join(User, User.id == AssessmentMember.user_id)
        .where(AssessmentMember.assessment_id == a.id, AssessmentMember.user_id == user_id)
    ).first()
    if row is None:
        raise NotFoundError("Member not found.")
    return row[0], row[1]


def update_member(
    db: Session, p: Principal, assessment_id: uuid.UUID, user_id: uuid.UUID, data: MemberUpdate
) -> list[MemberOut]:
    acc = resolve_assessment(db, p, assessment_id)
    require(acc.can_manage_members, "You do not have permission to manage members.")
    a = acc.assessment
    m, user = _membership(db, a, user_id)
    _check_role_fits(user, data.role)
    if m.role != data.role:
        _guard_last_lead(db, a, m, new_role=data.role, actor=p)
        old = m.role
        m.role = data.role
        audit.record(
            db,
            organization_id=a.organization_id,
            assessment_id=a.id,
            actor=p.user,
            action="assessment.member_role_changed",
            entity_type="user",
            entity_id=user.id,
            summary=f"Changed {user.full_name}'s role on “{a.name}” to {data.role.value}",
            details={"from": old.value, "to": data.role.value},
            ip_address=p.ip,
        )
    db.flush()
    return _members(db, a.id)


def remove_member(
    db: Session, p: Principal, assessment_id: uuid.UUID, user_id: uuid.UUID
) -> list[MemberOut]:
    acc = resolve_assessment(db, p, assessment_id)
    require(acc.can_manage_members, "You do not have permission to manage members.")
    a = acc.assessment
    m, user = _membership(db, a, user_id)
    _guard_last_lead(db, a, m, new_role=None, actor=p)
    db.delete(m)
    audit.record(
        db,
        organization_id=a.organization_id,
        assessment_id=a.id,
        actor=p.user,
        action="assessment.member_removed",
        entity_type="user",
        entity_id=user.id,
        summary=f"Removed {user.full_name} from “{a.name}”",
        ip_address=p.ip,
    )
    db.flush()
    return _members(db, a.id)


def _guard_last_lead(
    db: Session,
    a: Assessment,
    m: AssessmentMember,
    *,
    new_role: MemberRole | None,
    actor: Principal,
) -> None:
    """A lead analyst may not demote/remove the last lead (themselves included)
    unless an org-wide role is acting — otherwise the assessment could be left
    with nobody but managers able to administer it, by accident."""
    if m.role != MemberRole.LEAD or new_role == MemberRole.LEAD or actor.org_wide:
        return
    leads = db.scalar(
        select(func.count()).where(
            AssessmentMember.assessment_id == a.id, AssessmentMember.role == MemberRole.LEAD
        )
    )
    if leads <= 1:
        raise ConflictError("An assessment needs at least one lead. Add another lead first.")


# ------------------------------------------------------------------- activity
def activity(
    db: Session, p: Principal, assessment_id: uuid.UUID, *, page: int = 1, page_size: int = 25
) -> Page[ActivityItem]:
    acc = resolve_assessment(db, p, assessment_id)
    page = max(page, 1)
    page_size = min(max(page_size, 1), MAX_PAGE_SIZE)
    base = select(AuditLog).where(AuditLog.assessment_id == acc.assessment.id)
    total = db.scalar(select(func.count()).select_from(base.subquery())) or 0
    rows = db.execute(
        select(AuditLog, User.full_name)
        .outerjoin(User, User.id == AuditLog.actor_id)
        .where(AuditLog.assessment_id == acc.assessment.id)
        .order_by(AuditLog.created_at.desc(), AuditLog.id)
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    items = [
        ActivityItem(
            id=log.id,
            created_at=as_utc(log.created_at),
            action=log.action,
            summary=log.summary,
            actor_name=name,
            assessment_id=log.assessment_id,
            assessment_name=acc.assessment.name,
        )
        for log, name in rows
    ]
    return Page[ActivityItem](items=items, total=total, page=page, page_size=page_size)
