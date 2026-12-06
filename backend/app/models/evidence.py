"""Evidence and its append-only revision history."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base
from app.models._base import (
    Timestamps,
    UUIDPk,
    assessment_fk,
    enum_col,
    same_assessment_fk,
    scoped_unique,
    user_fk,
    utcnow,
)
from app.models.enums import EvidenceType


class Evidence(UUIDPk, Timestamps, Base):
    """One piece of evidence. Text (requests, responses, logs, notes…) lives in
    `content_text` so it can be masked on every read; uploaded files (images,
    PDFs, the original bytes of a text file) live in storage under a random key.

    `is_sensitive`: credential-like values were detected (masked on every read).
    `restricted`: the analyst restricted it — only people allowed to reveal
    evidence see its content, and it is never sent to the AI provider.
    Every change keeps the previous state as an `EvidenceRevision`.
    """

    __tablename__ = "evidence"
    __table_args__ = (
        scoped_unique("evidence"),
        same_assessment_fk("vulnerability_id", "vulnerabilities", "fk_evidence_vuln_scoped"),
        same_assessment_fk("import_job_id", "import_jobs", "fk_evidence_import_scoped"),
        Index("ix_evidence_assessment_created", "assessment_id", "created_at"),
        Index(
            "ix_evidence_files",
            "assessment_id",
            "size_bytes",
            postgresql_where=text("storage_key IS NOT NULL"),
            sqlite_where=text("storage_key IS NOT NULL"),
        ),
    )

    assessment_id: Mapped[uuid.UUID] = assessment_fk()
    vulnerability_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, index=True)
    evidence_type: Mapped[EvidenceType] = mapped_column(
        enum_col(EvidenceType, "evidence_type"), nullable=False
    )
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    content_text: Mapped[str | None] = mapped_column(Text)
    # Random server-generated path; never derived from the uploaded filename.
    storage_key: Mapped[str | None] = mapped_column(String(128), unique=True)
    original_filename: Mapped[str | None] = mapped_column(String(255))
    mime_type: Mapped[str | None] = mapped_column(String(127))
    size_bytes: Mapped[int | None] = mapped_column(BigInteger)
    sha256: Mapped[str | None] = mapped_column(String(64))
    is_sensitive: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_by_id: Mapped[uuid.UUID | None] = user_fk()
    # Set when the evidence came from a scanner import (so the import can be undone).
    import_job_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, index=True)
    # Phase 9 (0010)
    description: Mapped[str | None] = mapped_column(Text)
    restricted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    captured_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    updated_by_id: Mapped[uuid.UUID | None] = user_fk()


class EvidenceRevision(UUIDPk, Base):
    """The state of an evidence item before a change (append-only). Its file,
    if any, stays in storage until the evidence itself is deleted."""

    __tablename__ = "evidence_revisions"
    __table_args__ = (
        UniqueConstraint("evidence_id", "version"),
        same_assessment_fk(
            "evidence_id", "evidence", "fk_evrev_evidence_scoped", ondelete="CASCADE"
        ),
        Index(
            "ix_evrev_files",
            "assessment_id",
            "size_bytes",
            postgresql_where=text("storage_key IS NOT NULL"),
            sqlite_where=text("storage_key IS NOT NULL"),
        ),
    )

    assessment_id: Mapped[uuid.UUID] = assessment_fk()
    evidence_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    content_text: Mapped[str | None] = mapped_column(Text)
    storage_key: Mapped[str | None] = mapped_column(String(128))
    change_note: Mapped[str | None] = mapped_column(String(500))
    changed_by_id: Mapped[uuid.UUID | None] = user_fk()
    changed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    # Phase 9 (0010): the rest of the item as it was.
    title: Mapped[str | None] = mapped_column(String(300))
    evidence_type: Mapped[EvidenceType | None] = mapped_column(
        enum_col(EvidenceType, "evidence_revision_type")
    )
    description: Mapped[str | None] = mapped_column(Text)
    vulnerability_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)  # a record, not a link
    original_filename: Mapped[str | None] = mapped_column(String(255))
    mime_type: Mapped[str | None] = mapped_column(String(127))
    size_bytes: Mapped[int | None] = mapped_column(BigInteger)
    sha256: Mapped[str | None] = mapped_column(String(64))
    is_sensitive: Mapped[bool | None] = mapped_column(Boolean)
    restricted: Mapped[bool | None] = mapped_column(Boolean)
    captured_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
