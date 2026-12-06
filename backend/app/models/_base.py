"""Shared column helpers and mixins."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from sqlalchemy import JSON, DateTime, ForeignKey, ForeignKeyConstraint, UniqueConstraint, Uuid
from sqlalchemy import Enum as SAEnum
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

JsonType = JSON().with_variant(JSONB(), "postgresql")


def utcnow() -> datetime:
    return datetime.now(UTC)


def enum_col(enum_cls: type[Enum], name: str) -> SAEnum:
    """Portable enum: VARCHAR + named CHECK constraint, storing `.value`."""
    return SAEnum(
        enum_cls,
        name=name,
        native_enum=False,
        create_constraint=True,
        length=32,
        values_callable=lambda e: [m.value for m in e],
        validate_strings=True,
    )


class UUIDPk:
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)


class Timestamps:
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


def assessment_fk() -> Any:
    """`assessment_id` column used by every assessment-owned table."""
    return mapped_column(
        Uuid, ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )


def scoped_unique(table: str) -> UniqueConstraint:
    """(id, assessment_id) uniqueness so children can reference both columns."""
    return UniqueConstraint("id", "assessment_id", name=f"uq_{table}_id_assessment")


def same_assessment_fk(
    column: str, ref_table: str, name: str, *, ondelete: str | None = None
) -> ForeignKeyConstraint:
    """Composite FK guaranteeing the referenced row is in the SAME assessment.

    A plain FK on `column` only proves the row exists somewhere; this makes a
    cross-assessment link impossible at the database level. It is the only FK
    on the column (MATCH SIMPLE: a NULL column is not checked).

    Without `ondelete`, deleting a row that is still referenced is refused —
    services must unlink explicitly (and audit it). Deleting the whole
    assessment still cascades, because both sides go in the same statement.
    A paired single-column ON DELETE SET NULL FK is deliberately NOT used:
    PostgreSQL may fire the composite check before the SET NULL action, so
    deletes would fail unpredictably.
    """
    return ForeignKeyConstraint(
        [column, "assessment_id"],
        [f"{ref_table}.id", f"{ref_table}.assessment_id"],
        name=name,
        ondelete=ondelete,
    )


def user_fk(nullable: bool = True) -> Any:
    return mapped_column(Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=nullable)
