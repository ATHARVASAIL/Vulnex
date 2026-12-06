"""Comments, audit logs and integrations."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, String, Text, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base
from app.models._base import (
    JsonType,
    Timestamps,
    UUIDPk,
    assessment_fk,
    enum_col,
    user_fk,
    utcnow,
)
from app.models.enums import ImporterKind, IntegrationMode, NotificationKind


class Comment(UUIDPk, Timestamps, Base):
    __tablename__ = "comments"
    __table_args__ = (Index("ix_comment_target", "entity_type", "entity_id"),)

    assessment_id: Mapped[uuid.UUID] = assessment_fk()
    entity_type: Mapped[str] = mapped_column(String(40), nullable=False)
    entity_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    author_id: Mapped[uuid.UUID | None] = user_fk()
    body: Mapped[str] = mapped_column(Text, nullable=False)
    edited_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AuditLog(UUIDPk, Base):
    """Append-only record of who did what. Feeds "Recent activity"."""

    __tablename__ = "audit_logs"
    __table_args__ = (
        Index("ix_audit_org_created", "organization_id", "created_at"),
        Index("ix_audit_assessment_created", "assessment_id", "created_at"),
        # Audit-log viewer filters (Phase 11).
        Index("ix_audit_org_action_created", "organization_id", "action", "created_at"),
        Index("ix_audit_org_actor_created", "organization_id", "actor_id", "created_at"),
        Index("ix_audit_entity", "entity_type", "entity_id"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    # SET NULL, not CASCADE: the audit trail must outlive a deleted assessment.
    assessment_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("assessments.id", ondelete="SET NULL")
    )
    actor_id: Mapped[uuid.UUID | None] = user_fk()
    action: Mapped[str] = mapped_column(String(60), nullable=False)  # e.g. vulnerability.created
    entity_type: Mapped[str] = mapped_column(String(40), nullable=False)
    entity_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    summary: Mapped[str] = mapped_column(String(500), nullable=False)
    details: Mapped[dict] = mapped_column(JsonType, nullable=False, default=dict)
    ip_address: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class Integration(UUIDPk, Timestamps, Base):
    __tablename__ = "integrations"
    __table_args__ = (UniqueConstraint("organization_id", "kind"),)

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    kind: Mapped[ImporterKind] = mapped_column(
        enum_col(ImporterKind, "integration_kind"), nullable=False
    )
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    # Only FILE_IMPORT exists today; the UI must never label it "live".
    mode: Mapped[IntegrationMode] = mapped_column(
        enum_col(IntegrationMode, "integration_mode"),
        nullable=False,
        default=IntegrationMode.FILE_IMPORT,
    )
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    settings: Mapped[dict] = mapped_column(JsonType, nullable=False, default=dict)


class Notification(UUIDPk, Base):
    """An in-app notice for one user (Phase 11). Who may still see the thing it
    points to is checked again when notifications are listed."""

    __tablename__ = "notifications"
    __table_args__ = (
        Index("ix_notification_user_created", "user_id", "created_at"),
        Index("ix_notification_user_read", "user_id", "read_at"),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    assessment_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("assessments.id", ondelete="CASCADE"), index=True
    )
    actor_id: Mapped[uuid.UUID | None] = user_fk()
    kind: Mapped[NotificationKind] = mapped_column(
        enum_col(NotificationKind, "notification_kind"), nullable=False
    )
    entity_type: Mapped[str] = mapped_column(String(40), nullable=False)
    entity_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
