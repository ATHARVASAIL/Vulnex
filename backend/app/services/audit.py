"""Audit logging. Every write path calls `record` in the same transaction as
the change, so the change and its audit entry commit (or roll back) together."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.models import AuditLog, User


def record(
    db: Session,
    *,
    organization_id: uuid.UUID,
    actor: User | None,
    action: str,
    entity_type: str,
    entity_id: uuid.UUID | None,
    summary: str,
    assessment_id: uuid.UUID | None = None,
    details: dict[str, Any] | None = None,
    ip_address: str | None = None,
) -> AuditLog:
    entry = AuditLog(
        organization_id=organization_id,
        assessment_id=assessment_id,
        actor_id=actor.id if actor else None,
        action=action,
        entity_type=entity_type,
        entity_id=entity_id,
        summary=summary[:500],
        details=details or {},
        ip_address=ip_address,
    )
    db.add(entry)
    return entry
