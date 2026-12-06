"""The audit-log viewer (Phase 11).

Administrators and security managers read their own workspace's audit log,
filter it and export it as CSV. Entries are never changed or deleted here.
Free text in the details (notes, reasons) is masked like everywhere else, and
CSV cells can't start a spreadsheet formula. Exports are themselves audited.
"""

from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import UTC, date, datetime, time, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.errors import ValidationFailed
from app.models import Assessment, AuditLog, User
from app.schemas.collaboration import (
    AuditActor,
    AuditEntryOut,
    AuditFacets,
    AuditPage,
    FacetCount,
)
from app.services import audit
from app.services.access import Principal, require
from app.services.auth import as_utc
from app.services.vulniq.redact import redact

MAX_PAGE_SIZE = 100
EXPORT_MAX_ROWS = 50_000
FACETS_MAX = 300
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def _require(p: Principal) -> None:
    require(p.org_wide, "Only administrators and security managers can read the audit log.")


def _mask(value: Any, depth: int = 0) -> Any:
    if depth > 6:
        return "…"
    if isinstance(value, str):
        return redact(value, prose=True)[0]
    if isinstance(value, dict):
        return {str(k): _mask(v, depth + 1) for k, v in list(value.items())[:200]}
    if isinstance(value, list):
        return [_mask(v, depth + 1) for v in value[:200]]
    return value


def _day_start(d: date) -> datetime:
    return datetime.combine(d, time.min, tzinfo=UTC)


def _conditions(
    p: Principal,
    *,
    q: str | None,
    action: str | None,
    entity_type: str | None,
    actor_id: uuid.UUID | None,
    system_only: bool,
    assessment_id: uuid.UUID | None,
    date_from: date | None,
    date_to: date | None,
) -> list:
    if date_from and date_to and date_to < date_from:
        raise ValidationFailed("The end date is before the start date.")
    cond = [AuditLog.organization_id == p.org_id]
    if action:
        # "report." matches every report action; otherwise an exact action.
        if action.endswith("."):
            esc = action.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            cond.append(AuditLog.action.like(esc + "%", escape="\\"))
        else:
            cond.append(AuditLog.action == action)
    if entity_type:
        cond.append(AuditLog.entity_type == entity_type)
    if system_only:
        cond.append(AuditLog.actor_id.is_(None))
    elif actor_id is not None:
        cond.append(AuditLog.actor_id == actor_id)
    if assessment_id is not None:
        cond.append(AuditLog.assessment_id == assessment_id)
    if date_from:
        cond.append(AuditLog.created_at >= _day_start(date_from))
    if date_to:
        cond.append(AuditLog.created_at < _day_start(date_to + timedelta(days=1)))
    if q and q.strip():
        pat = (
            "%"
            + q.strip().lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            + "%"
        )
        cond.append(func.lower(AuditLog.summary).like(pat, escape="\\"))
    return cond


def _select(cond: list):
    return (
        select(AuditLog, User.full_name, User.email, Assessment.name)
        .outerjoin(User, User.id == AuditLog.actor_id)
        .outerjoin(Assessment, Assessment.id == AuditLog.assessment_id)
        .where(*cond)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
    )


def _entry(log: AuditLog, name, email, a_name) -> AuditEntryOut:
    return AuditEntryOut(
        id=log.id,
        created_at=as_utc(log.created_at),
        actor=AuditActor(id=log.actor_id, name=name, email=email)
        if log.actor_id and name is not None
        else None,
        action=log.action,
        entity_type=log.entity_type,
        entity_id=log.entity_id,
        assessment_id=log.assessment_id,
        assessment_name=a_name,
        summary=redact(log.summary, prose=True)[0],
        details=_mask(log.details or {}),
        ip_address=log.ip_address,
    )


def list_entries(
    db: Session, p: Principal, *, page: int = 1, page_size: int = 50, **filters
) -> AuditPage:
    _require(p)
    page = max(page, 1)
    page_size = min(max(page_size, 1), MAX_PAGE_SIZE)
    cond = _conditions(p, **filters)
    total = db.scalar(select(func.count()).select_from(AuditLog).where(*cond)) or 0
    rows = db.execute(_select(cond).offset((page - 1) * page_size).limit(page_size)).all()
    return AuditPage(items=[_entry(*r) for r in rows], total=total, page=page, page_size=page_size)


def facets(db: Session, p: Principal) -> AuditFacets:
    _require(p)
    org = AuditLog.organization_id == p.org_id

    def counts(col) -> list[FacetCount]:
        rows = db.execute(
            select(col, func.count())
            .where(org)
            .group_by(col)
            .order_by(func.count().desc(), col)
            .limit(FACETS_MAX)
        ).all()
        return [FacetCount(value=v, count=n) for v, n in rows]

    return AuditFacets(actions=counts(AuditLog.action), entity_types=counts(AuditLog.entity_type))


def _cell(value: Any) -> str:
    text = "" if value is None else str(value)
    text = text.replace("\x00", "")
    return "'" + text if text.startswith(_FORMULA_START) else text


EXPORT_COLUMNS = (
    "time_utc",
    "actor",
    "actor_email",
    "action",
    "entity_type",
    "entity_id",
    "assessment",
    "summary",
    "ip_address",
    "details",
)


def export_csv(db: Session, p: Principal, **filters) -> tuple[bytes, int]:
    """Returns (CSV bytes, row count), at most EXPORT_MAX_ROWS rows, built in
    memory (a few MB at the cap) so the database session isn't needed while the
    response is sent. The export is audited."""
    _require(p)
    cond = _conditions(p, **filters)
    total = db.scalar(select(func.count()).select_from(AuditLog).where(*cond)) or 0
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(EXPORT_COLUMNS)
    rows_n = 0
    for log, name, email, a_name in db.execute(
        _select(cond).limit(EXPORT_MAX_ROWS).execution_options(yield_per=1000)
    ):
        e = _entry(log, name, email, a_name)
        w.writerow(
            [
                _cell(e.created_at.isoformat()),
                _cell(name or ("system" if log.actor_id is None else "deleted user")),
                _cell(email),
                _cell(e.action),
                _cell(e.entity_type),
                _cell(e.entity_id),
                _cell(a_name),
                _cell(e.summary),
                _cell(e.ip_address),
                _cell(json.dumps(e.details, ensure_ascii=False, default=str)),
            ]
        )
        rows_n += 1
    audit.record(
        db,
        organization_id=p.org_id,
        actor=p.user,
        action="audit.exported",
        entity_type="audit_log",
        entity_id=None,
        summary=f"Exported {rows_n} audit-log entries as CSV",
        details={
            "rows": rows_n,
            "capped": total > EXPORT_MAX_ROWS,
            "filters": {k: str(v) for k, v in filters.items() if v not in (None, False, "")},
        },
        ip_address=p.ip,
    )
    db.flush()
    # BOM: spreadsheet apps then read the file as UTF-8.
    return ("\ufeff" + buf.getvalue()).encode("utf-8"), rows_n
