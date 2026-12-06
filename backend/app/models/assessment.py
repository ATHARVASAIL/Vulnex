"""Assessments and their memberships."""

from __future__ import annotations

import uuid
from datetime import date, datetime

from sqlalchemy import (
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.db import Base
from app.models._base import Timestamps, UUIDPk, enum_col, user_fk, utcnow
from app.models.enums import AssessmentStatus, AssessmentType, Environment, MemberRole


class Assessment(UUIDPk, Timestamps, Base):
    __tablename__ = "assessments"
    __table_args__ = (
        UniqueConstraint("organization_id", "name"),
        # Case-insensitive uniqueness, matching the service-level check, so a
        # race between two creates cannot produce "Portal" and "portal".
        Index("uq_assessments_org_lower_name", "organization_id", text("lower(name)"), unique=True),
        CheckConstraint(
            "end_date IS NULL OR start_date IS NULL OR end_date >= start_date",
            name="date_order",
        ),
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    client_name: Mapped[str] = mapped_column(String(200), nullable=False)
    application_name: Mapped[str | None] = mapped_column(String(200))
    assessment_type: Mapped[AssessmentType] = mapped_column(
        enum_col(AssessmentType, "assessment_type"), nullable=False
    )
    environment: Mapped[Environment] = mapped_column(
        enum_col(Environment, "assessment_environment"),
        nullable=False,
        default=Environment.PRODUCTION,
    )
    scope: Mapped[str | None] = mapped_column(Text)
    start_date: Mapped[date | None] = mapped_column(Date)
    end_date: Mapped[date | None] = mapped_column(Date)
    status: Mapped[AssessmentStatus] = mapped_column(
        enum_col(AssessmentStatus, "assessment_status"),
        nullable=False,
        default=AssessmentStatus.PLANNED,
        index=True,
    )
    description: Mapped[str | None] = mapped_column(Text)
    created_by_id: Mapped[uuid.UUID | None] = user_fk()

    organization = relationship("Organization", back_populates="assessments")
    members = relationship(
        "AssessmentMember", back_populates="assessment", cascade="all, delete-orphan"
    )


class AssessmentMember(UUIDPk, Base):
    __tablename__ = "assessment_members"
    __table_args__ = (UniqueConstraint("assessment_id", "user_id"),)

    assessment_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    role: Mapped[MemberRole] = mapped_column(
        enum_col(MemberRole, "member_role"), nullable=False, default=MemberRole.TESTER
    )
    added_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    assessment = relationship("Assessment", back_populates="members")
