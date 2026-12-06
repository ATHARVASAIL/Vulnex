"""Organizations (workspaces) and users."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import BigInteger, Boolean, DateTime, ForeignKey, Integer, String, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.db import Base
from app.models._base import Timestamps, UUIDPk, enum_col, utcnow
from app.models.enums import UserRole


class Organization(UUIDPk, Timestamps, Base):
    """A workspace. `is_demo` marks the only place sample data may exist."""

    __tablename__ = "organizations"

    name: Mapped[str] = mapped_column(String(200), nullable=False)
    slug: Mapped[str] = mapped_column(String(80), nullable=False, unique=True)
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # Phase 12: everyone must set up two-step sign-in before using the workspace.
    require_mfa: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    users = relationship("User", back_populates="organization", passive_deletes=True)
    assessments = relationship("Assessment", back_populates="organization", passive_deletes=True)


class User(UUIDPk, Timestamps, Base):
    __tablename__ = "users"

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    email: Mapped[str] = mapped_column(String(320), nullable=False, unique=True)
    full_name: Mapped[str] = mapped_column(String(200), nullable=False)
    # Nullable until Phase 2 sets passwords; a NULL hash can never authenticate.
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    role: Mapped[UserRole] = mapped_column(
        enum_col(UserRole, "user_role"), nullable=False, default=UserRole.SECURITY_ANALYST
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    password_changed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Account lockout (works across worker processes, unlike the IP limiter).
    failed_login_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Set when an administrator sets a temporary password (Phase 11): until the
    # user picks their own, the API answers only sign-out and password change.
    must_change_password: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # Two-step sign-in (Phase 12): the TOTP secret, encrypted with
    # DATA_ENCRYPTION_KEY; a pending secret while the person sets it up; when it
    # was turned on; the last time step used (a code can't be replayed).
    mfa_secret: Mapped[str | None] = mapped_column(String(500))
    mfa_pending_secret: Mapped[str | None] = mapped_column(String(500))
    mfa_enabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    mfa_last_step: Mapped[int | None] = mapped_column(BigInteger)

    organization = relationship("Organization", back_populates="users")


class UserSession(UUIDPk, Base):
    """Server-side session. Only token digests are stored; revocation is real."""

    __tablename__ = "user_sessions"

    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    csrf_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ip_address: Mapped[str | None] = mapped_column(String(64))
    user_agent: Mapped[str | None] = mapped_column(String(300))
